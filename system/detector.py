"""Motor de detección: escaneos, Nmap, bots, fuerza bruta e intentos de hacking."""

import ipaddress
import re
import threading
import time
from collections import deque
from urllib.parse import unquote_plus

from system import protection
from system.alerts import crear_alerta
from system.bots import analizar_bot
from system.logs import registro
from system.util import limpiar_texto, nombre_servicio

VENTANA_ESCANEO = 12.0        # ventana para considerar conexiones recientes
UMBRAL_ESCANEO = 8            # puertos distintos -> escaneo
UMBRAL_NMAP = 18              # puertos distintos -> escaneo tipo Nmap
COOLDOWN_ESCANEO = 45.0
PAUSA_ESCANEO = 15.0          # inactividad que cierra una sesión de escaneo
SESION_ESCANEO_MAX = 300.0    # duración máxima de una misma sesión de barrido
ACTUALIZAR_ESCANEO_CADA = 1.0
ACTUALIZAR_ESCANEO_PUERTOS = 15

VENTANA_BRUTA = 30.0
UMBRAL_BRUTA = 10             # conexiones al mismo puerto de autenticación
COOLDOWN_BRUTA = 60.0

_LOOPBACK = {"127.0.0.1", "::1", "localhost", "::ffff:127.0.0.1"}


def _es_loopback(ip):
    texto = str(ip or "").strip().lower()
    if texto in _LOOPBACK:
        return True
    try:
        addr = ipaddress.ip_address(texto)
    except ValueError:
        return False
    if getattr(addr, "ipv4_mapped", None) is not None:
        addr = addr.ipv4_mapped
    return addr.is_loopback or addr.is_unspecified

PUERTOS_AUTH = {
    21, 22, 23, 25, 110, 143, 389, 445, 465, 587, 993, 995,
    1433, 1521, 3306, 3389, 5432, 5900, 6379, 27017,
}

# (nombre, severidad, regex). Patrones estrictos para evitar falsos positivos:
# se exige contexto de ataque real, no una simple palabra o símbolo aislado.
PATRONES_HACK = (
    ("Inyección SQL", "critica", re.compile(
        r"(\bunion\s+(?:all\s+)?select\b"
        r"|(?:'|%27)\s*(?:or|and)\s+(?:'|\")?\w+(?:'|\")?\s*=\s*(?:'|\")?\w+"
        r"|\bor\s+1\s*=\s*1\b"
        r"|(?:'|%27)\s*(?:--|#)"
        r"|\bsleep\s*\(\s*\d+\s*\)"
        r"|\bbenchmark\s*\("
        r"|\binformation_schema\b"
        r"|\bdrop\s+table\b"
        r"|\bxp_cmdshell\b"
        r"|\bwaitfor\s+delay\b)", re.IGNORECASE)),
    ("Cross-Site Scripting (XSS)", "alta", re.compile(
        r"(<script\b|onerror\s*=|onload\s*=|javascript:|<svg[^>]*onload|<iframe\b)",
        re.IGNORECASE)),
    ("Traversal de directorios", "alta", re.compile(
        r"(\.\./\.\.|/etc/passwd|/etc/shadow|win\.ini|boot\.ini|\.\.\\\\)",
        re.IGNORECASE)),
    ("Inyección de comandos", "critica", re.compile(
        r"(;\s*(?:cat|ls|id|whoami|uname|wget|curl|bash|sh|nc|python|perl|rm|echo|sleep|ping|nslookup)\b"
        r"|\$\((?:cat|ls|id|whoami|uname|wget|curl|bash|sh|nc|python|perl|rm|echo|sleep|ping|nslookup)\b[^)]*\)"
        r"|`(?:cat|ls|id|whoami|uname|wget|curl|bash|sh|nc|python|perl|rm|echo|sleep|ping|nslookup)\b[^`]*`"
        r"|\|\s*(?:bash|sh|nc|netcat)\b"
        r"|&&\s*(?:cat|id|whoami|wget|curl)\b)", re.IGNORECASE)),
    ("Intento de exploit / shell remoto", "critica", re.compile(
        r"(/bin/(?:ba)?sh|cmd\.exe|powershell\s+-|wget\s+https?://|curl\s+https?://"
        r"|base64\s+-d|chmod\s+\+x|nc\s+-e\b)", re.IGNORECASE)),
    ("Reconocimiento de archivos sensibles", "media", re.compile(
        r"(/\.env\b|/\.git/config|/wp-config\.php|/phpmyadmin|/wp-login\.php"
        r"|/wp-admin\b|/xmlrpc\.php|/server-status|/actuator\b)", re.IGNORECASE)),
)

RE_HERRAMIENTA = re.compile(
    r"\b(nmap|masscan|zmap|zgrab|sqlmap|nikto|nuclei|shodan|censys|dirbuster|gobuster|wpscan)\b",
    re.IGNORECASE,
)


class Detector:
    def __init__(self):
        self._lock = threading.RLock()
        self._clientes = {}
        self._ultima_purga = 0.0

    def reiniciar(self):
        with self._lock:
            self._clientes.clear()

    def _cliente(self, ip, ahora):
        cliente = self._clientes.get(ip)
        if cliente is None:
            cliente = {
                "puertos": {},
                "conexiones": deque(),
                "auth": {},
                "escaneo": None,
                "ultimo_bot_ts": 0.0,
                "ultimo_hack_ts": {},
                "ultimo_bruta_ts": 0.0,
                "ultimo_bloqueo_log_ts": 0.0,
                "ultimo_conexion_log_ts": 0.0,
                "ultimo_ts": ahora,
            }
            self._clientes[ip] = cliente
        cliente["ultimo_ts"] = ahora
        if len(self._clientes) > 5000 or ahora - self._ultima_purga > 30.0:
            self._ultima_purga = ahora
            self._purgar(ahora)
        return cliente

    def _purgar(self, ahora):
        viejos = [ip for ip, c in self._clientes.items()
                  if ahora - c["ultimo_ts"] > 180.0]
        for ip in viejos:
            del self._clientes[ip]

    # ------------------------------------------------------------------ escaneo
    @staticmethod
    def _nivel_sesion(ses):
        total = len(ses["puertos"])
        if total < UMBRAL_ESCANEO:
            return 0
        if total >= UMBRAL_NMAP or ses.get("firma"):
            return 2
        return 1

    @staticmethod
    def _textos_escaneo(ip, ses, nivel):
        total = len(ses["puertos"])
        es_nmap = nivel == 2
        tipo = "nmap" if es_nmap else "escaneo"
        severidad = "alta" if es_nmap else "media"
        titulo = ("Escaneo de puertos tipo Nmap detectado" if es_nmap
                  else "Escaneo de puertos detectado")
        descripcion = (f"{ip} realizó un barrido de {total} puertos "
                       "distintos mediante conexiones TCP.")
        puerto = ses.get("ultimo_puerto")
        servicio = ses.get("ultimo_servicio") or nombre_servicio(puerto)
        fragmento = ses.get("muestra_payload") or ""
        duracion = round(max(0.0, ses["ultimo_ts"] - ses["inicio_ts"]), 1)
        muestra = sorted(ses["puertos"].keys())
        detalles_alerta = {
            "total_puertos": total,
            "puertos": muestra[:25],
            "servicio": servicio,
            "duracion": duracion,
            "firma_herramienta": bool(ses.get("firma")),
        }
        detalles_evento = {
            "total_puertos": total,
            "ventana": PAUSA_ESCANEO,
            "duracion": duracion,
            "puertos": muestra[:40],
            "muestra_payload": fragmento[:180],
            "firma_herramienta": bool(ses.get("firma")),
        }
        mensaje = (f"{ip} tocó {total} puertos distintos "
                   f"(último: {puerto}/tcp {servicio}).")
        return {
            "tipo": tipo, "severidad": severidad, "titulo": titulo,
            "descripcion": descripcion, "mensaje": mensaje,
            "puerto": puerto, "servicio": servicio,
            "detalles_alerta": detalles_alerta,
            "detalles_evento": detalles_evento,
        }

    def _emitir_escaneo_nuevo(self, ip, ses, nivel, ahora):
        datos = self._textos_escaneo(ip, ses, nivel)
        evento = registro.agregar_evento(
            datos["tipo"], datos["severidad"], datos["titulo"],
            datos["mensaje"], ip=ip, puerto=datos["puerto"],
            servicio=datos["servicio"], detalles=datos["detalles_evento"],
        )
        ses["evento_id"] = evento["id"]

        # Reutiliza una alerta de escaneo activa reciente de la misma IP
        # (cooldown) para no inundar el panel con avisos por cada ráfaga.
        existente = registro.buscar_alerta_escaneo(
            ip, ahora - COOLDOWN_ESCANEO)
        nivel_existente = 0
        if existente:
            nivel_existente = 2 if existente.get("tipo") == "nmap" else 1

        alerta = None
        actualizable = True
        if existente:
            repeticiones = int(existente.get("repeticiones") or 1) + 1
            ses["repeticiones"] = repeticiones
            if nivel >= nivel_existente:
                alerta = registro.actualizar_alerta(
                    existente["id"],
                    tipo=datos["tipo"],
                    severidad=datos["severidad"],
                    titulo=datos["titulo"],
                    descripcion=datos["descripcion"],
                    puerto=datos["puerto"],
                    servicio=datos["servicio"],
                    detalles=datos["detalles_alerta"],
                    repeticiones=repeticiones,
                    ultima_ts=ahora,
                )
                ses["alerta_nivel"] = nivel
            else:
                # La alerta activa ya es más grave (p. ej. Nmap): solo se
                # contabiliza la repetición sin rebajar su severidad.
                alerta = registro.actualizar_alerta(
                    existente["id"],
                    repeticiones=repeticiones,
                    ultima_ts=ahora,
                )
                ses["alerta_nivel"] = nivel_existente
                actualizable = False
        else:
            alerta = crear_alerta(
                datos["tipo"], datos["severidad"], datos["titulo"],
                datos["descripcion"], ip=ip, puerto=datos["puerto"],
                detalles=datos["detalles_alerta"],
            )
            ses["alerta_nivel"] = nivel

        ses["alerta_id"] = alerta["id"] if alerta else None
        if alerta:
            ses["repeticiones"] = int(alerta.get("repeticiones") or 1)
        ses["alerta_actualizable"] = actualizable
        ses["nivel"] = nivel
        ses["total_reportado"] = len(ses["puertos"])
        ses["ultima_actualizacion"] = ahora

        if (actualizable and alerta
                and datos["severidad"] in ("alta", "critica")):
            from system import answer
            answer.responder_a_alerta(alerta)

    def _actualizar_escaneo_existente(self, ip, ses, nivel, ahora):
        datos = self._textos_escaneo(ip, ses, nivel)
        escalada = nivel > int(ses.get("nivel") or 0)
        registro.actualizar_evento(
            ses["evento_id"],
            tipo=datos["tipo"],
            severidad=datos["severidad"],
            titulo=datos["titulo"],
            mensaje=datos["mensaje"],
            puerto=datos["puerto"],
            servicio=datos["servicio"],
            detalles=datos["detalles_evento"],
        )
        alerta_id = ses.get("alerta_id")
        alerta_nivel = int(ses.get("alerta_nivel") or 0)
        actualizada = None
        if alerta_id:
            if nivel >= alerta_nivel or ses.get("alerta_actualizable"):
                campos_alerta = {
                    "tipo": datos["tipo"],
                    "severidad": datos["severidad"],
                    "titulo": datos["titulo"],
                    "descripcion": datos["descripcion"],
                    "puerto": datos["puerto"],
                    "servicio": datos["servicio"],
                    "detalles": datos["detalles_alerta"],
                    "ultima_ts": ahora,
                }
                if escalada:
                    repeticiones = int(ses.get("repeticiones") or 1) + 1
                    campos_alerta["repeticiones"] = repeticiones
                    ses["repeticiones"] = repeticiones
                actualizada = registro.actualizar_alerta(
                    alerta_id, **campos_alerta)
                if actualizada is not None:
                    ses["alerta_nivel"] = max(alerta_nivel, nivel)
                    ses["alerta_actualizable"] = True
            else:
                actualizada = registro.actualizar_alerta(
                    alerta_id, ultima_ts=ahora)
        if actualizada is None and ses.get("alerta_actualizable", True):
            actualizada = crear_alerta(
                datos["tipo"], datos["severidad"], datos["titulo"],
                datos["descripcion"], ip=ip, puerto=datos["puerto"],
                detalles=datos["detalles_alerta"],
            )
            if actualizada:
                ses["alerta_id"] = actualizada["id"]
                ses["alerta_nivel"] = nivel
                ses["repeticiones"] = int(
                    actualizada.get("repeticiones") or 1)
        if (escalada and actualizada
                and datos["severidad"] in ("alta", "critica")):
            from system import answer
            answer.responder_a_alerta(actualizada)
        ses["nivel"] = nivel
        ses["total_reportado"] = len(ses["puertos"])
        ses["ultima_actualizacion"] = ahora

    def _volcar_escaneo(self, ip, ses, ahora):
        if not ses or not ses.get("evento_id"):
            return
        total = len(ses["puertos"])
        if total == ses.get("total_reportado"):
            return
        nivel = self._nivel_sesion(ses)
        if nivel:
            self._actualizar_escaneo_existente(ip, ses, nivel, ahora)

    def _registrar_escaneo(self, ip, puerto, ahora, firma=False, fragmento="",
                           servicio=None, es_syn=False):
        """Registra un puerto tocado y mantiene la sesión de escaneo abierta.

        Devuelve información del estado de escaneo para que la conexión normal
        no se registre mientras el barrido sigue en curso.
        """
        with self._lock:
            cliente = self._cliente(ip, ahora)
            ses = cliente.get("escaneo")
            expirada = False
            if ses is not None:
                inactivo = ahora - ses["ultimo_ts"]
                duracion = ahora - ses["inicio_ts"]
                expirada = (inactivo > PAUSA_ESCANEO
                            or duracion > SESION_ESCANEO_MAX)
            if ses is None or expirada:
                if ses is not None:
                    self._volcar_escaneo(ip, ses, ahora)
                ses = {
                    "inicio_ts": ahora,
                    "ultimo_ts": ahora,
                    "puertos": {},
                    "firma": bool(firma),
                    "evento_id": None,
                    "alerta_id": None,
                    "alerta_nivel": 0,
                    "alerta_actualizable": True,
                    "nivel": 0,
                    "total_reportado": 0,
                    "ultima_actualizacion": 0.0,
                    "muestra_payload": fragmento[:180] if fragmento else "",
                    "ultimo_puerto": puerto,
                    "ultimo_servicio": servicio or nombre_servicio(puerto),
                    "repeticiones": 1,
                }
                cliente["escaneo"] = ses
            else:
                if firma:
                    ses["firma"] = True
                if fragmento and not es_syn:
                    ses["muestra_payload"] = fragmento[:180]
                ses["ultimo_ts"] = ahora
                ses["ultimo_puerto"] = puerto
                if servicio:
                    ses["ultimo_servicio"] = servicio

            nuevo_puerto = puerto not in ses["puertos"]
            ses["puertos"][puerto] = ahora
            if nuevo_puerto or es_syn:
                ses["ultimo_ts"] = ahora
            total = len(ses["puertos"])
            nivel = self._nivel_sesion(ses)

            if nivel == 0:
                return {
                    "nivel": 0, "total": total,
                    "evento_id": None, "en_escaneo": False,
                }

            if not ses.get("evento_id"):
                self._emitir_escaneo_nuevo(ip, ses, nivel, ahora)
            else:
                escalada = nivel > int(ses.get("nivel") or 0)
                pendientes = total - int(ses.get("total_reportado") or 0)
                if escalada or (
                    pendientes > 0
                    and (ahora - ses.get("ultima_actualizacion", 0.0)
                         >= ACTUALIZAR_ESCANEO_CADA
                         or pendientes >= ACTUALIZAR_ESCANEO_PUERTOS)
                ):
                    self._actualizar_escaneo_existente(ip, ses, nivel, ahora)

            return {
                "nivel": nivel,
                "total": total,
                "evento_id": ses.get("evento_id"),
                "en_escaneo": bool(ses.get("evento_id")),
            }

    def procesar_pendientes(self):
        """Vuelca totales finales de escaneos inactivos y purga clientes viejos."""
        ahora = time.time()
        with self._lock:
            for ip, cliente in list(self._clientes.items()):
                ses = cliente.get("escaneo")
                if not ses or not ses.get("evento_id"):
                    continue
                pendiente = len(ses["puertos"]) != ses.get("total_reportado")
                if not pendiente:
                    continue
                inactivo = ahora - ses["ultimo_ts"]
                vencida = (inactivo > PAUSA_ESCANEO
                           or ahora - ses["inicio_ts"] > SESION_ESCANEO_MAX)
                if inactivo >= 0.8 or vencida:
                    self._volcar_escaneo(ip, ses, ahora)

    # ------------------------------------------------------------------ principal
    def registrar_conexion(self, ip, puerto, datos=b"", banner=b"", servicio=None):
        ahora = time.time()
        try:
            puerto = int(puerto)
        except (TypeError, ValueError):
            return {"ok": False}
        if servicio is None:
            servicio = nombre_servicio(puerto)
        ip = str(ip or "desconocida")

        # 0) El tráfico loopback es local (el propio equipo) y no es una
        # amenaza: se ignora por completo para no generar alertas falsas.
        if _es_loopback(ip):
            return {"ok": True, "ignorado": True, "local": True}

        # 1) IP bloqueada: se rechaza y se registra (con rate-limit). Aun así
        # se sigue contando el puerto en la sesión de escaneo para que un
        # barrido no quede truncado al bloquear la IP.
        if protection.esta_bloqueado(ip):
            protection.registrar_intento(ip)
            with self._lock:
                cliente = self._cliente(ip, ahora)
                loguear = ahora - cliente["ultimo_bloqueo_log_ts"] > 10.0
                if loguear:
                    cliente["ultimo_bloqueo_log_ts"] = ahora
            if loguear:
                registro.agregar_evento(
                    "proteccion", "baja", "Conexión bloqueada",
                    f"{ip} intentó conectar al puerto {puerto}/tcp ({servicio}) pero está bloqueado.",
                    ip=ip, puerto=puerto, servicio=servicio,
                    detalles={"motivo": "IP en lista de bloqueo"},
                )
            self._registrar_escaneo(
                ip, puerto, ahora, firma=False, servicio=servicio)
            return {"ok": True, "bloqueado": True}

        if isinstance(datos, (bytes, bytearray)):
            texto = datos.decode("latin-1", "replace")[:4096]
        else:
            texto = str(datos or "")[:4096]
        texto_dec = unquote_plus(texto)
        fragmento = limpiar_texto(texto_dec if texto_dec != texto else texto, 180)
        firma_nmap = bool(RE_HERRAMIENTA.search(texto)
                          or RE_HERRAMIENTA.search(texto_dec))

        with self._lock:
            cliente = self._cliente(ip, ahora)
            # Puertos distintos recientes (para no registrar como conexión
            # normal cada puerto de un barrido).
            puertos = cliente["puertos"]
            for p, ts in list(puertos.items()):
                if ahora - ts > VENTANA_ESCANEO:
                    del puertos[p]
            puertos[puerto] = ahora
            cliente["conexiones"].append(ahora)
            while (cliente["conexiones"]
                   and ahora - cliente["conexiones"][0] > 30.0):
                cliente["conexiones"].popleft()

        info_escaneo = self._registrar_escaneo(
            ip, puerto, ahora, firma=firma_nmap, fragmento=fragmento,
            servicio=servicio)
        emitido = bool(info_escaneo.get("en_escaneo"))

        # 2) Intentos de hacking por firma del payload
        hack_coincidencias = []
        for nombre, severidad, patron in PATRONES_HACK:
            if patron.search(texto) or patron.search(texto_dec):
                hack_coincidencias.append((nombre, severidad))

        for nombre, severidad in hack_coincidencias:
            with self._lock:
                cliente = self._cliente(ip, ahora)
                ultimo = cliente["ultimo_hack_ts"].get(nombre, 0.0)
                if ahora - ultimo < 1.0:
                    continue
                cliente["ultimo_hack_ts"][nombre] = ahora
            emitido = True
            registro.agregar_evento(
                "hack", severidad, nombre,
                f"Intento de {nombre.lower()} desde {ip} hacia {puerto}/tcp ({servicio}): {fragmento}",
                ip=ip, puerto=puerto, servicio=servicio,
                detalles={
                    "patron": nombre,
                    "payload": fragmento,
                    "banner_servicio": limpiar_texto(banner, 80),
                },
            )
            crear_alerta(
                "hack", severidad, f"{nombre}",
                f"{ip} envió un payload malicioso al puerto {puerto}/tcp ({servicio}).",
                ip=ip, puerto=puerto,
                detalles={"patron": nombre, "payload": fragmento,
                          "servicio": servicio},
            )
            if protection.esta_bloqueado(ip):
                return {"ok": True, "bloqueado": True, "hack": True}

        # 2b) Inspección NGFW: DPI/IPS, aplicación L7 y filtro web
        info_ngfw = None
        try:
            from system.ngfw import motor as ngfw_motor
            info_ngfw = ngfw_motor.inspeccionar_honeypot(
                ip, puerto, datos, servicio=servicio)
        except Exception:
            info_ngfw = None
        if info_ngfw and info_ngfw.get("bloqueado"):
            if info_ngfw.get("etapa") == "ips" or protection.esta_bloqueado(ip):
                return {"ok": True, "bloqueado": True, "ips": True}
            emitido = True
            try:
                registro.agregar_evento(
                    "ngfw",
                    "alta" if info_ngfw.get("etapa") == "webfilter" else "media",
                    f"NGFW: {info_ngfw.get('motivo') or 'Tráfico bloqueado'}",
                    f"{ip} hacia {puerto}/tcp ({servicio}): "
                    f"{info_ngfw.get('motivo')}",
                    ip=ip, puerto=puerto, servicio=servicio,
                    detalles={
                        "etapa": info_ngfw.get("etapa"),
                        "aplicacion": (info_ngfw.get("aplicacion") or {}).get("id"),
                        "dominio": info_ngfw.get("dominio") or "",
                        "payload": fragmento,
                    },
                )
            except Exception:
                pass
            return {"ok": True, "bloqueado": True, "ngfw": True}
        if info_ngfw and info_ngfw.get("hallazgos"):
            emitido = True

        # 3) Bots / clientes automatizados (no duplicar si ya es un hack)
        info_bot = analizar_bot(texto) if not hack_coincidencias else None
        if info_bot:
            with self._lock:
                cliente = self._cliente(ip, ahora)
                loguear_bot = ahora - cliente["ultimo_bot_ts"] > 3.0
                if loguear_bot:
                    cliente["ultimo_bot_ts"] = ahora
            if loguear_bot:
                emitido = True
                agresivo = info_bot["agresivo"]
                severidad = "media" if agresivo else "baja"
                titulo = ("Bot agresivo detectado" if agresivo
                          else "Bot / crawler detectado")
                detalle = info_bot["ruta"] or info_bot["user_agent"]
                registro.agregar_evento(
                    "bot", severidad, titulo,
                    f"{info_bot['nombre']} desde {ip} en {puerto}/tcp ({servicio}): {detalle}",
                    ip=ip, puerto=puerto, servicio=servicio,
                    detalles={
                        "bot": info_bot["nombre"],
                        "user_agent": info_bot["user_agent"],
                        "ruta": info_bot["ruta"],
                        "agresivo": agresivo,
                        "payload": fragmento,
                    },
                )
                if agresivo:
                    crear_alerta(
                        "bot", "alta", f"Bot agresivo: {info_bot['nombre']}",
                        f"Herramienta automatizada {info_bot['nombre']} detectada desde {ip}.",
                        ip=ip, puerto=puerto,
                        detalles={"bot": info_bot["nombre"],
                                  "user_agent": info_bot["user_agent"],
                                  "ruta": info_bot["ruta"]},
                    )
                    if protection.esta_bloqueado(ip):
                        return {"ok": True, "bloqueado": True, "bot": True}

        # 4) Fuerza bruta contra servicios de autenticación
        if puerto in PUERTOS_AUTH:
            with self._lock:
                cliente = self._cliente(ip, ahora)
                cola = cliente["auth"].setdefault(puerto, deque())
                cola.append(ahora)
                while cola and ahora - cola[0] > VENTANA_BRUTA:
                    cola.popleft()
                intentos = len(cola)
                puede_emitir = ahora - cliente["ultimo_bruta_ts"] > COOLDOWN_BRUTA
                if intentos >= UMBRAL_BRUTA and puede_emitir:
                    cliente["ultimo_bruta_ts"] = ahora
                else:
                    puede_emitir = False
            if puede_emitir:
                emitido = True
                registro.agregar_evento(
                    "hack", "alta", f"Fuerza bruta contra {servicio}",
                    f"{intentos} intentos de autenticación desde {ip} al puerto {puerto}/tcp ({servicio}) en {VENTANA_BRUTA:.0f}s.",
                    ip=ip, puerto=puerto, servicio=servicio,
                    detalles={"intentos": intentos, "ventana": VENTANA_BRUTA,
                              "servicio": servicio, "payload": fragmento},
                )
                crear_alerta(
                    "hack", "alta", f"Posible fuerza bruta contra {servicio}",
                    f"{intentos} conexiones sospechosas desde {ip} al puerto {puerto}/tcp.",
                    ip=ip, puerto=puerto,
                    detalles={"intentos": intentos, "servicio": servicio},
                )
                if protection.esta_bloqueado(ip):
                    return {"ok": True, "bloqueado": True, "hack": True}

        # 5) Conexión normal (solo la primera de cada ráfaga, con rate-limit)
        if not emitido:
            with self._lock:
                cliente = self._cliente(ip, ahora)
                total_recientes = len(cliente["puertos"])
                loguear = (total_recientes <= 1
                           and ahora - cliente["ultimo_conexion_log_ts"] > 30.0)
                if loguear:
                    cliente["ultimo_conexion_log_ts"] = ahora
            if loguear:
                registro.agregar_evento(
                    "conexion", "info", "Conexión entrante",
                    f"Conexión desde {ip} al puerto {puerto}/tcp ({servicio}).",
                    ip=ip, puerto=puerto, servicio=servicio,
                    detalles={"banner": limpiar_texto(banner, 80)},
                )
        return {"ok": True, "bloqueado": protection.esta_bloqueado(ip)}

    def registrar_syn(self, ip, puerto):
        """Detecta paquetes SYN entrantes (escaneos -sS) sin completar TCP."""
        ahora = time.time()
        try:
            puerto = int(puerto)
        except (TypeError, ValueError):
            return
        ip = str(ip or "").strip()
        if not ip or _es_loopback(ip):
            return
        try:
            self._registrar_escaneo(
                ip, puerto, ahora, firma=False,
                servicio=nombre_servicio(puerto), es_syn=True)
        except Exception:
            pass


detector = Detector()


def registrar_conexion(ip, puerto, datos=b"", banner=b"", servicio=None):
    return detector.registrar_conexion(ip, puerto, datos, banner, servicio)


def registrar_syn(ip, puerto):
    return detector.registrar_syn(ip, puerto)


def procesar_pendientes():
    return detector.procesar_pendientes()


def reiniciar():
    detector.reiniciar()
