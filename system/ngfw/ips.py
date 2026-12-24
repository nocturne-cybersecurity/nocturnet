"""Sistema de prevención de intrusiones (IPS) basado en las firmas DPI.

Modos:
- ``alertar``: registra la detección, crea alerta/evento y audita, pero deja
  pasar el tráfico.
- ``bloquear``: además bloquea la IP origen (si no es local/privada) durante
  ``duracion_bloqueo`` segundos mediante ``protection``.

Las firmas se evalúan sobre el payload real mediante ``system.ngfw.dpi``.
"""

import json
import threading
import time
from collections import deque

from system import db, protection
from system.ngfw import auditoria
from system.ngfw.dpi import SIGNATURAS_DPI, analizar_payload
from system.util import es_ip_local, hora_texto

CLAVE_CONFIG = "ngfw_ips"

ORDEN = ("info", "baja", "media", "alta", "critica")

CONFIG_DEFECTO = {
    "habilitado": True,
    "modo": "alertar",
    "severidad_minima": "alta",
    "duracion_bloqueo": 1800,
    "categorias": {
        "malware": True,
        "exploit": True,
        "exfiltracion": True,
    },
    "firmas_deshabilitadas": [],
}

_CATEGORIAS = {
    "malware": "Malware",
    "exploit": "Exploits",
    "exfiltracion": "Exfiltración de datos",
}


def _cargar_config():
    valor = db.obtener_config(CLAVE_CONFIG)
    config = json.loads(json.dumps(CONFIG_DEFECTO))
    if valor:
        try:
            dato = json.loads(valor)
            if isinstance(dato, dict):
                config["habilitado"] = bool(dato.get("habilitado", True))
                modo = str(dato.get("modo") or "alertar").lower()
                if modo in ("alertar", "bloquear"):
                    config["modo"] = modo
                sev = str(dato.get("severidad_minima") or "alta").lower()
                if sev in ORDEN:
                    config["severidad_minima"] = sev
                try:
                    duracion = int(dato.get("duracion_bloqueo", 1800))
                    config["duracion_bloqueo"] = max(0, min(duracion, 86400 * 7))
                except (TypeError, ValueError):
                    pass
                categorias = dato.get("categorias")
                if isinstance(categorias, dict):
                    for cat in config["categorias"]:
                        if cat in categorias:
                            config["categorias"][cat] = bool(categorias[cat])
                firmas = dato.get("firmas_deshabilitadas")
                if isinstance(firmas, list):
                    validas = {s["id"] for s in SIGNATURAS_DPI}
                    config["firmas_deshabilitadas"] = [
                        str(f) for f in firmas if str(f) in validas]
        except (TypeError, ValueError):
            pass
    return config


def _guardar_config(config):
    try:
        db.guardar_config(
            CLAVE_CONFIG, json.dumps(config, ensure_ascii=False, separators=(",", ":")))
    except Exception:
        pass


class IPS:
    def __init__(self):
        self._lock = threading.RLock()
        self._config = None
        self._stats = {
            "detecciones": 0,
            "bloqueos": 0,
            "alertar": 0,
            "por_firma": {},
            "por_categoria": {},
        }
        self._ultimas = deque(maxlen=40)
        self._alertas_contadas = deque(maxlen=2000)
        self._vistas = set()
        self._cooldown_bloqueo = {}

    def _cargar(self):
        with self._lock:
            if self._config is None:
                self._config = _cargar_config()

    # ------------------------------------------------------------------ config
    def configurar(self, habilitado=None, modo=None, severidad_minima=None,
                   duracion_bloqueo=None, categorias=None,
                   firmas_deshabilitadas=None):
        self._cargar()
        with self._lock:
            if habilitado is not None:
                self._config["habilitado"] = bool(habilitado)
            if modo is not None:
                valor = str(modo).strip().lower()
                if valor not in ("alertar", "bloquear"):
                    raise ValueError("Modo IPS inválido (alertar o bloquear)")
                self._config["modo"] = valor
            if severidad_minima is not None:
                valor = str(severidad_minima).strip().lower()
                if valor not in ORDEN:
                    raise ValueError("Severidad mínima inválida")
                self._config["severidad_minima"] = valor
            if duracion_bloqueo is not None:
                try:
                    duracion = int(duracion_bloqueo)
                except (TypeError, ValueError) as exc:
                    raise ValueError("Duración de bloqueo inválida") from exc
                self._config["duracion_bloqueo"] = max(0, min(duracion, 86400 * 7))
            if categorias is not None:
                if not isinstance(categorias, dict):
                    raise ValueError("Categorías inválidas")
                for cat, valor in categorias.items():
                    if cat not in _CATEGORIAS:
                        raise ValueError(f"Categoría desconocida: {cat}")
                    self._config["categorias"][cat] = bool(valor)
            if firmas_deshabilitadas is not None:
                if not isinstance(firmas_deshabilitadas, (list, tuple, set)):
                    raise ValueError("Lista de firmas inválida")
                validas = {s["id"] for s in SIGNATURAS_DPI}
                desconocidas = [f for f in firmas_deshabilitadas if str(f) not in validas]
                if desconocidas:
                    raise ValueError(f"Firma desconocida: {desconocidas[0]}")
                self._config["firmas_deshabilitadas"] = sorted(
                    {str(f) for f in firmas_deshabilitadas})
            _guardar_config(self._config)
            return self.estado()["config"]

    def config(self):
        self._cargar()
        with self._lock:
            return json.loads(json.dumps(self._config))

    # ------------------------------------------------------------------ análisis
    def _firma_activa(self, hallazgo, config):
        if hallazgo.get("id") in set(config.get("firmas_deshabilitadas") or ()):
            return False
        if not config.get("categorias", {}).get(hallazgo.get("categoria"), True):
            return False
        return True

    def evaluar_payload(self, ip, puerto, payload, protocolo="tcp",
                        dominio="", servicio=None, detectar=True, omitir=None,
                        auditar=True):
        """Analiza un payload con las firmas DPI y aplica la política IPS.

        Devuelve un diccionario con ``permitido``, ``bloqueado``, ``hallazgos``
        y las alertas generadas. No lanza excepciones por fallos de red.
        """
        self._cargar()
        config = self.config()
        resultado = {
            "permitido": True,
            "bloqueado": False,
            "hallazgos": [],
            "alertas": [],
            "modo": config["modo"],
            "habilitado": config["habilitado"],
            "motivo": "",
        }
        if not payload:
            return resultado
        if isinstance(payload, str):
            datos = payload.encode("latin-1", "ignore")
        else:
            datos = bytes(payload)
        if not datos:
            return resultado
        todos = analizar_payload(datos)
        omitidas = set(omitir or ())
        hallazgos = [
            h for h in todos
            if self._firma_activa(h, config) and h.get("id") not in omitidas]
        resultado["hallazgos"] = hallazgos
        if not hallazgos or not config["habilitado"]:
            return resultado

        resultado["detectado"] = True
        ip = str(ip or "").strip() or None
        ahora = time.time()
        firma_principal = hallazgos[0]
        max_sev = max(hallazgos, key=lambda h: ORDEN.index(h["severidad"])
                      if h["severidad"] in ORDEN else 0)
        umbral = ORDEN.index(config["severidad_minima"])
        debe_bloquear = (
            config["modo"] == "bloquear"
            and ORDEN.index(max_sev["severidad"]) >= umbral
        )
        bloqueado = False
        motivo_bloqueo = ""
        if debe_bloquear and ip:
            if es_ip_local(ip):
                motivo_bloqueo = "IP local/privada: no se bloquea"
            else:
                firma_id = max_sev["id"]
                if ahora - self._cooldown_bloqueo.get((ip, firma_id), 0) > 5.0:
                    self._cooldown_bloqueo[(ip, firma_id)] = ahora
                    try:
                        bloqueo = protection.bloquear_ip(
                            ip,
                            motivo=f"IPS: {max_sev['nombre']}",
                            duracion=config["duracion_bloqueo"],
                            origen="ips",
                        )
                    except Exception:
                        bloqueo = None
                    if bloqueo:
                        bloqueado = True
                        motivo_bloqueo = "IP bloqueada por IPS"
                        with self._lock:
                            self._stats["bloqueos"] += 1
                        try:
                            from system.logs import registro
                            registro.agregar_evento(
                                "respuesta", "media", "IP bloqueada por IPS",
                                f"El IPS bloqueó {ip} durante "
                                f"{config['duracion_bloqueo'] // 60} min por "
                                f"{max_sev['nombre']} en el puerto {puerto}.",
                                ip=ip, puerto=puerto, servicio=servicio,
                                detalles={"firma": max_sev["id"],
                                          "regla": max_sev["nombre"],
                                          "modo": "ips"},
                            )
                        except Exception:
                            pass
                    else:
                        motivo_bloqueo = "No se pudo bloquear la IP"
                else:
                    bloqueado = protection.esta_bloqueado(ip)
                    if bloqueado:
                        motivo_bloqueo = "IP ya bloqueada"

        resultado["bloqueado"] = bloqueado
        resultado["permitido"] = not bloqueado
        resultado["motivo"] = motivo_bloqueo
        with self._lock:
            self._stats["detecciones"] += 1
        for h in hallazgos:
            with self._lock:
                self._stats["por_firma"][h["id"]] = (
                    self._stats["por_firma"].get(h["id"], 0) + 1)
                self._stats["por_categoria"][h["categoria"]] = (
                    self._stats["por_categoria"].get(h["categoria"], 0) + 1)
                if not bloqueado:
                    self._stats["alertar"] += 1
                self._ultimas.appendleft({
                    "ts": ahora,
                    "hora": hora_texto(ahora),
                    "ip": ip,
                    "puerto": puerto,
                    "firma": h["id"],
                    "nombre": h["nombre"],
                    "categoria": h["categoria"],
                    "severidad": h["severidad"],
                    "dominio": dominio or "",
                    "bloqueado": bloqueado,
                    "modo": config["modo"],
                })
            if not auditar:
                continue
            accion = "bloquear" if bloqueado else "permitir"
            auditoria.registrar(
                accion, "ips", protocolo=protocolo, ip_origen=ip, puerto_destino=puerto,
                aplicacion="ips", dominio=dominio or None, regla=h["nombre"],
                motivo=("Bloqueada por IPS: " if bloqueado else "Detección IPS (modo alerta): ")
                + h["descripcion"],
                severidad=h["severidad"], detalles={
                    "firma": h["id"], "categoria": h["categoria"],
                    "evidencia": h.get("evidencia", ""),
                    "bloqueado": bloqueado,
                })

        if detectar:
            from system.alerts import crear_alerta
            for h in hallazgos:
                try:
                    alerta = crear_alerta(
                        "ips", h["severidad"],
                        f"IPS: {h['nombre']}",
                        f"{ip or 'Origen desconocido'} activó la firma «{h['nombre']}» "
                        f"({h['categoria']}) en el puerto {puerto}/tcp. "
                        f"{'IP bloqueada automáticamente.' if bloqueado else 'Modo ' + config['modo'] + '.'}",
                        ip=ip, puerto=puerto,
                        detalles={
                            "firma": h["id"],
                            "categoria": h["categoria"],
                            "descripcion": h["descripcion"],
                            "evidencia": h.get("evidencia", ""),
                            "dominio": dominio or "",
                            "bloqueado": bloqueado,
                            "modo": config["modo"],
                            "servicio": servicio,
                        },
                        auto=False,
                    )
                    if alerta:
                        aid = alerta.get("id")
                        resultado["alertas"].append(aid)
                        with self._lock:
                            if aid is not None:
                                self._vistas.add(aid)
                except Exception:
                    pass
        return resultado

    def registrar_deteccion(self, alerta):
        """Contabiliza alertas IPS creadas por el resto del sistema."""
        if not isinstance(alerta, dict):
            return
        tipo = str(alerta.get("tipo") or "").lower()
        if tipo not in ("ips", "ngfw"):
            return
        aid = alerta.get("id")
        with self._lock:
            if aid is not None:
                if aid in self._vistas:
                    return
                self._vistas.add(aid)
                if len(self._vistas) > 5000:
                    self._alertas_contadas.extend(list(self._vistas)[:1000])
                    self._vistas.clear()
                self._stats["detecciones"] += 1
                det = alerta.get("detalles") or {}
                firma = det.get("firma")
                if firma:
                    # por_firma ya se actualiza en evaluar_payload; solo se usa
                    # el contador global para alertas externas.
                    pass

    def reiniciar_estadisticas(self):
        with self._lock:
            self._stats = {
                "detecciones": 0,
                "bloqueos": 0,
                "alertar": 0,
                "por_firma": {},
                "por_categoria": {},
            }
            self._ultimas.clear()
            self._vistas.clear()
        return self.estado()

    def estado(self):
        self._cargar()
        with self._lock:
            firmas = []
            for s in SIGNATURAS_DPI:
                item = dict(s)
                item["habilitada"] = s["id"] not in set(
                    self._config.get("firmas_deshabilitadas") or ())
                firmas.append(item)
            return {
                "config": json.loads(json.dumps(self._config)),
                "estadisticas": {
                    "detecciones": self._stats["detecciones"],
                    "bloqueos": self._stats["bloqueos"],
                    "alertar": self._stats["alertar"],
                    "por_firma": dict(self._stats["por_firma"]),
                    "por_categoria": dict(self._stats["por_categoria"]),
                },
                "firmas": firmas,
                "categorias": dict(_CATEGORIAS),
                "ultimas": list(self._ultimas)[:25],
            }


ips = IPS()
