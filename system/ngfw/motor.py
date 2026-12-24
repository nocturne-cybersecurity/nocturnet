"""Motor NGFW: orquesta filtrado, estado, NAT, DPI, IPS, web y auditoría.

``evaluar_flujo`` procesa un paquete (bytes o diccionario normalizado) a través
de todas las etapas del firewall y devuelve la decisión junto con el detalle de
cada inspección. ``inspeccionar_honeypot`` es el punto de integración con las
conexiones capturadas por el honeypot.
"""

import base64
import ipaddress
import struct
import threading
import time

from system.ngfw import auditoria, forward, paquetes
from system.ngfw import ddos as ddos_mod
from system.ngfw import vpn as vpn_mod
from system.ngfw.dnsproxy import proxy_dns
from system.ngfw.dpi import (
    APLICACIONES, CATEGORIAS_APPS, FIRMAS_DPI, extraer_dominio,
    identificar_aplicacion, normalizar_dominio,
)
from system.ngfw.estado import estado_conexiones
from system.ngfw.ips import ips
from system.ngfw.nat import nat
from system.ngfw.reglas import reglas
from system.ngfw.webfilter import filtro_web
from system.util import hora_texto, limpiar_texto, nombre_servicio

ORDEN = ("info", "baja", "media", "alta", "critica")
_OMITIR_HONEYPOT = {"sql_injection", "xss", "traversal", "command_injection"}


def _sev_max(hallazgos):
    if not hallazgos:
        return "info"
    mejor = hallazgos[0].get("severidad") or "info"
    for h in hallazgos[1:]:
        sev = h.get("severidad") or "info"
        nivel_sev = ORDEN.index(sev) if sev in ORDEN else -1
        nivel_mejor = ORDEN.index(mejor) if mejor in ORDEN else -1
        if nivel_sev > nivel_mejor:
            mejor = sev
    return mejor


def _a_entero_puerto(valor, nombre):
    if valor is None or valor == "":
        return None
    try:
        p = int(valor)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{nombre} inválido") from exc
    if not 0 <= p <= 65535:
        raise ValueError(f"{nombre} fuera de rango (0-65535)")
    return p


def _ip_valida(valor, nombre, defecto=None):
    texto = str(valor if valor not in (None, "") else (defecto or "")).strip()
    if not texto:
        raise ValueError(f"{nombre} es obligatoria")
    try:
        ipaddress.ip_address(texto)
    except ValueError as exc:
        raise ValueError(f"{nombre} inválida: {texto}") from exc
    return texto


class MotorNGFW:
    def __init__(self):
        self._lock = threading.RLock()
        self._stats = {
            "evaluaciones": 0,
            "permitidas": 0,
            "bloqueadas": 0,
            "por_etapa": {},
            "ultima": None,
        }
        self._cooldown_audit = {}
        self._cooldown_alerta = {}

    # ------------------------------------------------------------------ normalización
    def normalizar(self, entrada):
        """Convierte bytes, hex/base64 o un dict en un flujo normalizado."""
        if isinstance(entrada, (bytes, bytearray)):
            datos = bytes(entrada)
            parseado = paquetes.parsear_paquete(datos)
            if parseado is None:
                raise ValueError("El paquete no es un IPv4/IPv6 válido")
            return self._normalizar_dict(parseado)
        if not isinstance(entrada, dict):
            raise ValueError("Formato de paquete no soportado")
        datos = None
        if entrada.get("paquete_hex"):
            try:
                datos = bytes.fromhex(str(entrada["paquete_hex"]).strip())
            except ValueError as exc:
                raise ValueError("paquete_hex inválido") from exc
        elif entrada.get("paquete_base64"):
            try:
                datos = base64.b64decode(str(entrada["paquete_base64"]), validate=True)
            except Exception as exc:
                raise ValueError("paquete_base64 inválido") from exc
        elif isinstance(entrada.get("paquete"), (bytes, bytearray)):
            datos = bytes(entrada["paquete"])
        if datos is not None:
            parseado = paquetes.parsear_paquete(datos)
            if parseado is None:
                raise ValueError("El paquete no es un IPv4/IPv6 válido")
            for clave in ("dominio", "interfaz", "usar_estado", "flags"):
                if clave in entrada and entrada[clave] not in (None, ""):
                    parseado[clave] = entrada[clave]
            return self._normalizar_dict(parseado)
        return self._normalizar_dict(entrada)

    def _normalizar_dict(self, entrada):
        entrada = dict(entrada or {})
        protocolo = str(entrada.get("protocolo") or "tcp").strip().lower()
        alias = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6"}
        protocolo = alias.get(protocolo, protocolo)
        if protocolo not in ("tcp", "udp", "icmp", "icmpv6"):
            raise ValueError("Protocolo no soportado (tcp, udp, icmp, icmpv6)")
        ip_origen = _ip_valida(entrada.get("ip_origen"), "IP origen", "10.0.0.5")
        ip_destino = _ip_valida(entrada.get("ip_destino"), "IP destino", "203.0.113.10")
        po = _a_entero_puerto(entrada.get("puerto_origen"), "Puerto origen")
        pd = _a_entero_puerto(entrada.get("puerto_destino"), "Puerto destino")
        payload = entrada.get("payload")
        if entrada.get("payload_base64"):
            try:
                payload = base64.b64decode(
                    str(entrada["payload_base64"]), validate=True)
            except Exception as exc:
                raise ValueError("payload_base64 inválido") from exc
        elif entrada.get("payload_hex"):
            try:
                payload = bytes.fromhex(str(entrada["payload_hex"]).strip())
            except ValueError as exc:
                raise ValueError("payload_hex inválido") from exc
        elif payload is None:
            payload = b""
        elif isinstance(payload, str):
            payload = payload.encode("latin-1", "ignore")
        elif isinstance(payload, (bytes, bytearray)):
            payload = bytes(payload)
        else:
            raise ValueError("payload inválido")
        flags = entrada.get("flags")
        if isinstance(flags, str):
            flags_dict = paquetes.parsear_flags(flags)
            flags_texto = ",".join(k for k, v in flags_dict.items() if v)
            flags_valor = flags_dict
        elif isinstance(flags, dict):
            flags_dict = paquetes.parsear_flags(flags)
            flags_texto = ",".join(k for k, v in flags_dict.items() if v)
            flags_valor = flags_dict
        else:
            flags_valor = None
            flags_texto = str(entrada.get("flags_texto") or "")
        dominio = ""
        if entrada.get("dominio"):
            dominio = normalizar_dominio(entrada["dominio"]) or ""
        longitud = entrada.get("longitud")
        try:
            longitud = int(longitud) if longitud not in (None, "") else (
                len(payload) if entrada.get("ip_origen") else 0)
        except (TypeError, ValueError):
            longitud = len(payload)
        usar_estado = entrada.get("usar_estado", True)
        if isinstance(usar_estado, str):
            usar_estado = usar_estado.strip().lower() not in ("0", "false", "no")
        return {
            "version": int(entrada.get("version") or (
                6 if ":" in ip_origen or ":" in ip_destino else 4)),
            "protocolo": protocolo,
            "ip_origen": ip_origen,
            "ip_destino": ip_destino,
            "puerto_origen": po,
            "puerto_destino": pd,
            "flags": flags_valor,
            "flags_texto": flags_texto,
            "payload": payload,
            "dominio": dominio,
            "interfaz": str(entrada.get("interfaz") or "").strip(),
            "longitud": longitud,
            "fragmentado": bool(entrada.get("fragmentado")),
            "usar_estado": bool(usar_estado),
        }

    def _resumen(self, flujo):
        payload = flujo.get("payload") or b""
        return {
            "version": flujo.get("version"),
            "protocolo": flujo.get("protocolo"),
            "ip_origen": flujo.get("ip_origen"),
            "puerto_origen": flujo.get("puerto_origen"),
            "ip_destino": flujo.get("ip_destino"),
            "puerto_destino": flujo.get("puerto_destino"),
            "longitud": flujo.get("longitud"),
            "flags": flujo.get("flags_texto") or "",
            "fragmentado": bool(flujo.get("fragmentado")),
            "payload_len": len(payload),
            "payload_preview": limpiar_texto(payload[:180], 160),
        }

    # ------------------------------------------------------------------ auditoría / estado
    def _auditar(self, res, accion, etapa, motivo, severidad, flujo, zona_o,
                 zona_d, dst, dp, regla, auditar, extra=None):
        if not auditar:
            res["auditoria"] = False
            return
        detalles = {
            "zonas": {"origen": zona_o, "destino": zona_d},
            "estado": res.get("estado"),
            "aplicacion": (res.get("aplicacion") or {}).get("id"),
            "nat_entrada": bool(res.get("nat_entrada")),
            "nat_salida": bool(res.get("nat_salida")),
            "payload_len": len(flujo.get("payload") or b""),
        }
        if res.get("hallazgos"):
            detalles["firmas"] = [h.get("id") for h in res["hallazgos"]]
        if extra:
            detalles.update(extra)
        auditoria.registrar(
            accion, etapa, protocolo=flujo.get("protocolo"),
            ip_origen=flujo.get("ip_origen"),
            puerto_origen=flujo.get("puerto_origen"),
            ip_destino=dst, puerto_destino=dp,
            zona_origen=zona_o, zona_destino=zona_d,
            aplicacion=(res.get("aplicacion") or {}).get("id"),
            dominio=res.get("dominio") or None, regla=regla, motivo=motivo,
            severidad=severidad, longitud=flujo.get("longitud"), detalles=detalles)
        res["auditoria"] = True

    def _contar(self, permitido, etapa):
        with self._lock:
            self._stats["evaluaciones"] += 1
            self._stats["permitidas" if permitido else "bloqueadas"] += 1
            self._stats["por_etapa"][etapa] = (
                self._stats["por_etapa"].get(etapa, 0) + 1)
            self._stats["ultima"] = hora_texto(time.time())

    def _denegar(self, res, etapa, motivo, regla, severidad, flujo, zona_o,
                 zona_d, dst, dp, auditar, extra=None):
        res["permitido"] = False
        res["accion"] = "bloquear"
        res["etapa"] = etapa
        res["motivo"] = motivo
        res["regla"] = regla or "—"
        res["severidad"] = severidad
        self._auditar(res, "bloquear", etapa, motivo, severidad, flujo,
                      zona_o, zona_d, dst, dp, regla, auditar, extra)
        self._contar(False, etapa)
        return res

    def _permitir(self, res, etapa, motivo, regla, severidad, flujo, zona_o,
                  zona_d, dst, dp, auditar, extra=None, auditar_final=True):
        res["permitido"] = True
        res["accion"] = "permitir"
        res["etapa"] = etapa
        res["motivo"] = motivo
        res["regla"] = regla or "Política por defecto"
        res["severidad"] = severidad
        if auditar_final:
            self._auditar(res, "permitir", etapa, motivo, severidad, flujo,
                          zona_o, zona_d, dst, dp, regla, auditar, extra)
        else:
            res["auditoria"] = True
        self._contar(True, etapa)
        return res

    # ------------------------------------------------------------------ motor
    def evaluar_flujo(self, entrada, auditar=True):
        flujo = self.normalizar(entrada)
        proto = flujo["protocolo"]
        ip_o = flujo["ip_origen"]
        ip_d = flujo["ip_destino"]
        po = flujo["puerto_origen"]
        pd = flujo["puerto_destino"]
        payload = flujo.get("payload") or b""
        interfaz = flujo.get("interfaz") or None

        # NAT de entrada (DNAT) antes de evaluar zonas/reglas.
        nat_entrada = None
        if proto in ("tcp", "udp") and pd is not None:
            nat_entrada = nat.traducir_entrada(ip_d, pd, proto, interfaz)
        dst = nat_entrada["ip_traducida"] if nat_entrada else ip_d
        dp = nat_entrada["puerto_traducido"] if nat_entrada else pd

        zona_o = reglas.zona_de(ip_o)
        zona_d = reglas.zona_de(dst)
        res = {
            "permitido": True,
            "accion": "permitir",
            "etapa": "permitir",
            "motivo": "Permitido",
            "regla": "Política por defecto",
            "severidad": "info",
            "paquete": self._resumen(flujo),
            "destino_efectivo": {"ip": dst, "puerto": dp},
            "zonas": {"origen": zona_o, "destino": zona_d, "politica": None},
            "estado": None,
            "aplicacion": None,
            "dominio": "",
            "hallazgos": [],
            "nat_entrada": nat_entrada,
            "nat_salida": None,
            "auditoria": False,
        }

        # 1) Inspección con estado
        est = None
        usa_estado = bool(flujo.get("usar_estado", True)) and proto in (
            "tcp", "udp", "icmp", "icmpv6")
        if usa_estado:
            est = estado_conexiones.procesar(
                proto, ip_o, po, dst, dp,
                flags=flujo.get("flags") if proto == "tcp" else None,
                longitud=flujo.get("longitud") or len(payload))
            res["estado"] = est["estado"]
            if est["estado"] == "invalid":
                return self._denegar(
                    res, "estado",
                    est.get("motivo") or "Paquete TCP inválido",
                    "Stateful", "baja", flujo, zona_o, zona_d, dst, dp,
                    auditar, {"flags": flujo.get("flags_texto") or ""})
        establecido = bool(est and est.get("existente"))
        regla_aplicada = "Política por defecto"
        fr = None

        # 2) Políticas de zona y reglas de filtrado (solo conexiones nuevas)
        if not establecido:
            zp = reglas.evaluar_zonas(zona_o, zona_d)
            res["zonas"]["politica"] = zp
            if not zp.get("permitido"):
                return self._denegar(
                    res, "zonas", zp.get("motivo") or "Política de zonas denegada",
                    "Zonas", "media", flujo, zona_o, zona_d, dst, dp, auditar)
            fr = reglas.evaluar_reglas(
                {"protocolo": proto, "ip_origen": ip_o, "ip_destino": dst,
                 "puerto_origen": po, "puerto_destino": dp},
                zona_o, zona_d, defecto=reglas.politica_defecto)
            regla_aplicada = fr.get("regla") or "Política por defecto"
            res["regla_id"] = fr.get("regla_id")
            if fr.get("accion") == "bloquear":
                return self._denegar(
                    res, "filtrado",
                    f"Denegado por la regla «{regla_aplicada}»",
                    regla_aplicada, "media", flujo, zona_o, zona_d, dst, dp,
                    auditar)

        # 3) Filtrado web / DNS
        dominio = flujo.get("dominio") or ""
        if not dominio and payload:
            dominio = extraer_dominio(payload, proto, dp or pd)
        if dominio:
            dominio = normalizar_dominio(dominio) or dominio
        res["dominio"] = dominio
        if dominio:
            wf = filtro_web.evaluar_dominio(dominio)
            res["webfilter"] = wf
            if wf.get("bloqueado"):
                severidad = ("alta" if wf.get("categoria") in
                             ("malware", "phishing") else "media")
                if wf.get("categoria") in ("malware", "phishing") and auditar:
                    try:
                        from system.alerts import crear_alerta
                        crear_alerta(
                            "webfilter", "alta",
                            f"Dominio bloqueado: {dominio}",
                            f"El filtro web bloqueó {dominio} "
                            f"({wf.get('motivo')}) para {ip_o}.",
                            ip=ip_o, puerto=dp or pd,
                            detalles={"dominio": dominio,
                                      "categoria": wf.get("categoria"),
                                      "coincidencia": wf.get("coincidencia"),
                                      "servicio": nombre_servicio(dp or pd)},
                            auto=False)
                    except Exception:
                        pass
                return self._denegar(
                    res, "webfilter", wf.get("motivo") or "Dominio bloqueado",
                    wf.get("coincidencia") or wf.get("categoria") or "Lista web",
                    severidad, flujo, zona_o, zona_d, dst, dp, auditar)

        # 4) Control de aplicaciones L7
        app = identificar_aplicacion(payload, dp or pd, proto, dominio)
        res["aplicacion"] = app
        if app:
            ar = reglas.evaluar_app(app)
            if ar:
                res["regla_app"] = ar
                if ar.get("accion") == "bloquear":
                    return self._denegar(
                        res, "aplicaciones",
                        f"Aplicación bloqueada: {app.get('nombre')} "
                        f"({app.get('categoria')})",
                        ar.get("regla"), "media", flujo, zona_o, zona_d,
                        dst, dp, auditar,
                        {"app": app.get("id"), "categoria": app.get("categoria")})

        # 5) DPI / IPS
        hay_ips = False
        if payload:
            ips_res = ips.evaluar_payload(
                ip_o, dp if dp is not None else pd, payload,
                protocolo=proto, dominio=dominio,
                servicio=nombre_servicio(dp if dp is not None else pd),
                detectar=auditar, auditar=auditar)
            res["hallazgos"] = ips_res.get("hallazgos") or []
            res["ips"] = {
                "detectado": bool(res["hallazgos"]),
                "bloqueado": bool(ips_res.get("bloqueado")),
                "modo": ips_res.get("modo"),
                "alertas": ips_res.get("alertas") or [],
            }
            if not ips_res.get("permitido", True) or ips_res.get("bloqueado"):
                hallazgos = res["hallazgos"]
                res["permitido"] = False
                res["accion"] = "bloquear"
                res["etapa"] = "ips"
                res["motivo"] = ips_res.get("motivo") or "Detección IPS"
                res["regla"] = hallazgos[0]["nombre"] if hallazgos else "IPS"
                res["severidad"] = _sev_max(hallazgos)
                res["auditoria"] = True
                self._contar(False, "ips")
                return res
            hay_ips = bool(res["hallazgos"])

        # 6) Registrar conexión nueva y aplicar NAT de salida
        if est is not None and not establecido and usa_estado:
            estado_conexiones.registrar(
                proto, ip_o, po, dst, dp, estado="new",
                longitud=flujo.get("longitud") or len(payload))
        if proto in ("tcp", "udp"):
            nat_salida = nat.traducir_salida(
                ip_o, po, dst, dp, proto, interfaz)
            res["nat_salida"] = nat_salida

        if establecido:
            etapa = "estado"
            motivo = "Conexión establecida permitida por inspección con estado"
        else:
            etapa = "filtrado"
            motivo = (f"Permitido por la regla «{regla_aplicada}»"
                      if fr and fr.get("explicita")
                      else "Permitido por la política por defecto")
        if hay_ips:
            # ips.evaluar_payload ya registró la auditoría de la detección.
            return self._permitir(
                res, "ips",
                motivo + " · firmas DPI detectadas en modo "
                + str((res.get("ips") or {}).get("modo") or "alertar"),
                regla_aplicada, _sev_max(res["hallazgos"]), flujo, zona_o,
                zona_d, dst, dp, auditar, auditar_final=False)
        return self._permitir(
            res, etapa, motivo, regla_aplicada, "info", flujo, zona_o,
            zona_d, dst, dp, auditar)

    # ------------------------------------------------------------------ honeypot
    def _puede(self, dicc, clave, segundos):
        ahora = time.time()
        with self._lock:
            if ahora - dicc.get(clave, 0) < segundos:
                return False
            dicc[clave] = ahora
            if len(dicc) > 4000:
                recorte = {k: v for k, v in dicc.items() if ahora - v < 120.0}
                dicc.clear()
                dicc.update(recorte)
            return True

    def inspeccionar_honeypot(self, ip, puerto, datos, servicio=None,
                              protocolo="tcp"):
        """Inspecciona el payload capturado por el honeypot (DPI/web/IPS)."""
        try:
            puerto_int = int(puerto)
        except (TypeError, ValueError):
            puerto_int = None
        if not datos:
            return {"permitido": True, "bloqueado": False, "etapa": None,
                    "motivo": "", "hallazgos": [], "aplicacion": None,
                    "dominio": ""}
        if isinstance(datos, str):
            payload = datos.encode("latin-1", "ignore")
        else:
            payload = bytes(datos)
        ip = str(ip or "").strip()
        dominio = extraer_dominio(payload, protocolo, puerto_int)
        res = {
            "permitido": True,
            "bloqueado": False,
            "etapa": None,
            "motivo": "",
            "hallazgos": [],
            "aplicacion": None,
            "dominio": dominio,
            "auditoria": False,
        }

        if dominio:
            wf = filtro_web.evaluar_dominio(dominio)
            res["webfilter"] = wf
            if wf.get("bloqueado"):
                res["permitido"] = False
                res["bloqueado"] = True
                res["etapa"] = "webfilter"
                res["motivo"] = wf.get("motivo") or "Dominio bloqueado"
                if self._puede(self._cooldown_audit,
                               ("wf", ip, dominio, puerto_int), 5.0):
                    auditoria.registrar(
                        "bloquear", "webfilter", protocolo=protocolo,
                        ip_origen=ip, puerto_destino=puerto_int,
                        zona_origen=reglas.zona_de(ip),
                        zona_destino=reglas.zona_de("0.0.0.0"),
                        aplicacion="web", dominio=dominio,
                        regla=wf.get("coincidencia") or wf.get("categoria"),
                        motivo=res["motivo"],
                        severidad="alta" if wf.get("categoria") in (
                            "malware", "phishing") else "media",
                        longitud=len(payload),
                        detalles={"origen": "honeypot",
                                  "categoria": wf.get("categoria")})
                res["auditoria"] = True
                if wf.get("categoria") in ("malware", "phishing") and \
                        self._puede(self._cooldown_alerta,
                                     ("wf", ip, dominio), 60.0):
                    try:
                        from system.alerts import crear_alerta
                        crear_alerta(
                            "webfilter", "alta",
                            f"Dominio bloqueado: {dominio}",
                            f"El filtro web bloqueó {dominio} "
                            f"({res['motivo']}) para {ip} en el puerto "
                            f"{puerto_int}/tcp.",
                            ip=ip, puerto=puerto_int,
                            detalles={"dominio": dominio,
                                      "categoria": wf.get("categoria"),
                                      "coincidencia": wf.get("coincidencia"),
                                      "servicio": servicio},
                            auto=False)
                    except Exception:
                        pass
                return res

        app = identificar_aplicacion(payload, puerto_int, protocolo, dominio)
        res["aplicacion"] = app
        if app:
            ar = reglas.evaluar_app(app)
            if ar:
                res["regla_app"] = ar
                if ar.get("accion") == "bloquear":
                    res["permitido"] = False
                    res["bloqueado"] = True
                    res["etapa"] = "aplicaciones"
                    res["motivo"] = (
                        f"Aplicación bloqueada: {app.get('nombre')} "
                        f"({app.get('categoria')})")
                    if self._puede(self._cooldown_audit,
                                   ("app", ip, puerto_int, app.get("id")), 5.0):
                        auditoria.registrar(
                            "bloquear", "aplicaciones", protocolo=protocolo,
                            ip_origen=ip, puerto_destino=puerto_int,
                            zona_origen=reglas.zona_de(ip),
                            aplicacion=app.get("id"), dominio=dominio or None,
                            regla=ar.get("regla"), motivo=res["motivo"],
                            severidad="media", longitud=len(payload),
                            detalles={"origen": "honeypot",
                                      "categoria": app.get("categoria")})
                    res["auditoria"] = True
                    return res

        ips_res = ips.evaluar_payload(
            ip, puerto_int, payload, protocolo=protocolo, dominio=dominio,
            servicio=servicio, detectar=True, omitir=_OMITIR_HONEYPOT)
        res["hallazgos"] = ips_res.get("hallazgos") or []
        res["ips"] = {"modo": ips_res.get("modo"),
                      "bloqueado": bool(ips_res.get("bloqueado")),
                      "alertas": ips_res.get("alertas") or []}
        if not ips_res.get("permitido", True) or ips_res.get("bloqueado"):
            res["permitido"] = False
            res["bloqueado"] = True
            res["etapa"] = "ips"
            res["motivo"] = ips_res.get("motivo") or "Detección IPS"
            res["auditoria"] = True
            return res
        if res["hallazgos"]:
            res["etapa"] = "ips"
            res["motivo"] = "Firmas detectadas en modo alerta"
            res["auditoria"] = True
            return res
        if dominio or (app and app.get("confianza") == "alta"):
            if self._puede(self._cooldown_audit,
                           ("allow", ip, puerto_int, dominio,
                            (app or {}).get("id")), 3.0):
                auditoria.registrar(
                    "permitir", "dpi", protocolo=protocolo, ip_origen=ip,
                    puerto_destino=puerto_int, zona_origen=reglas.zona_de(ip),
                    aplicacion=(app or {}).get("id"), dominio=dominio or None,
                    regla="permitido", motivo="Inspección NGFW sin bloqueos",
                    severidad="info", longitud=len(payload),
                    detalles={"origen": "honeypot"})
            res["auditoria"] = True
        return res

    # ------------------------------------------------------------------ resumen
    def estado(self):
        with self._lock:
            stats = {
                "evaluaciones": self._stats["evaluaciones"],
                "permitidas": self._stats["permitidas"],
                "bloqueadas": self._stats["bloqueadas"],
                "por_etapa": dict(self._stats["por_etapa"]),
                "ultima": self._stats["ultima"],
            }
        wf_estado = filtro_web.estado()
        auditoria_estado = auditoria.estadisticas()
        return {
            "motor": stats,
            "reglas": reglas.listar_reglas(),
            "politica_defecto": reglas.politica_defecto,
            "zonas": reglas.estado_zonas(),
            "apps": reglas.estado_apps(),
            "estado_conexiones": estado_conexiones.estadisticas(),
            "nat": nat.estado(),
            "forward": forward.estado(),
            "ips": ips.estado(),
            "ddos": ddos_mod.ddos.estado(),
            "webfilter": wf_estado,
            "dnsproxy": proxy_dns.estado(),
            "vpn": vpn_mod.gestor.estado(),
            "auditoria": auditoria_estado,
            "dpi": {
                "aplicaciones": APLICACIONES,
                "categorias": CATEGORIAS_APPS,
                "firmas": [{
                    "id": s["id"], "nombre": s["nombre"],
                    "categoria": s["categoria"], "severidad": s["severidad"],
                    "descripcion": s["descripcion"],
                } for s in FIRMAS_DPI],
            },
        }

    def iniciar_servicios(self):
        try:
            proxy_dns.iniciar_auto()
        except Exception:
            pass
        try:
            nat.iniciar_auto()
        except Exception:
            pass
        try:
            vpn_mod.gestor.iniciar_auto()
        except Exception:
            pass

    def detener_servicios(self):
        for fn in (
            lambda: proxy_dns.detener(guardar=False),
            lambda: forward.detener(),
            lambda: vpn_mod.gestor.detener_todo(),
        ):
            try:
                fn()
            except Exception:
                pass


motor = MotorNGFW()


def evaluar_flujo(entrada, auditar=True):
    return motor.evaluar_flujo(entrada, auditar=auditar)


def inspeccionar_honeypot(ip, puerto, datos, servicio=None, protocolo="tcp"):
    return motor.inspeccionar_honeypot(ip, puerto, datos, servicio, protocolo)


def estado():
    return motor.estado()


def iniciar_servicios():
    return motor.iniciar_servicios()


def detener_servicios():
    return motor.detener_servicios()
