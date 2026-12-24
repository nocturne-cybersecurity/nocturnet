"""Mitigación de DDoS: rate-limit de conexiones y protección SYN flood.

Se integra en el honeypot (``servidor.py``) y en la captura pasiva de SYN
(``sniffer.py``). Mantiene ventanas deslizantes por IP y una ventana global
para detectar ataques distribuidos. Cuando se supera un umbral puede bloquear
la IP origen (IPs públicas, vía ``protection``) y crear alertas.
"""

import json
import threading
import time
from collections import deque

from system import db, protection
from system.ngfw import auditoria
from system.util import hora_texto

CLAVE_CONFIG = "ngfw_ddos"

CONFIG_DEFECTO = {
    "habilitado": True,
    "limite_conexiones": 120,
    "ventana_conexiones": 10.0,
    "limite_syn": 180,
    "ventana_syn": 10.0,
    "limite_global": 600,
    "ventana_global": 5.0,
    "bloqueo_auto": True,
    "duracion_bloqueo": 900,
    "umbral_puertos": 0,
}


def _cargar_config():
    valor = db.obtener_config(CLAVE_CONFIG)
    config = dict(CONFIG_DEFECTO)
    if valor:
        try:
            dato = json.loads(valor)
            if isinstance(dato, dict):
                config["habilitado"] = bool(dato.get("habilitado", True))
                for clave in ("limite_conexiones", "limite_syn", "limite_global",
                              "duracion_bloqueo", "umbral_puertos"):
                    if clave in dato:
                        try:
                            config[clave] = max(0, int(dato[clave]))
                        except (TypeError, ValueError):
                            pass
                for clave in ("ventana_conexiones", "ventana_syn", "ventana_global"):
                    if clave in dato:
                        try:
                            config[clave] = max(0.5, min(300.0, float(dato[clave])))
                        except (TypeError, ValueError):
                            pass
                if "bloqueo_auto" in dato:
                    config["bloqueo_auto"] = bool(dato["bloqueo_auto"])
        except (TypeError, ValueError):
            pass
    return config


def _guardar_config(config):
    try:
        db.guardar_config(
            CLAVE_CONFIG, json.dumps(config, ensure_ascii=False, separators=(",", ":")))
    except Exception:
        pass


class MitigacionDDoS:
    def __init__(self):
        self._lock = threading.RLock()
        self._config = None
        self._conexiones = {}       # ip -> deque[ts]
        self._syn = {}              # ip -> deque[ts]
        self._puertos = {}          # ip -> {puerto: ts}
        self._global = deque()
        self._cooldown = {}         # (ip, tipo) -> ts
        self._cooldown_global = 0.0
        self._ultima_purga = 0.0
        self._stats = {
            "conexiones": 0,
            "syn": 0,
            "rechazadas": 0,
            "bloqueos": 0,
            "alertas": 0,
            "permitidas": 0,
        }
        self._por_ip = {}
        self._ultimas = deque(maxlen=40)

    def _cargar(self):
        with self._lock:
            if self._config is None:
                self._config = _cargar_config()

    def configurar(self, habilitado=None, limite_conexiones=None,
                   ventana_conexiones=None, limite_syn=None,
                   ventana_syn=None, limite_global=None, ventana_global=None,
                   bloqueo_auto=None, duracion_bloqueo=None,
                   umbral_puertos=None):
        self._cargar()
        with self._lock:
            cfg = self._config
            if habilitado is not None:
                cfg["habilitado"] = bool(habilitado)
            for nombre, valor, minimo, maximo in (
                ("limite_conexiones", limite_conexiones, 1, 100000),
                ("limite_syn", limite_syn, 1, 100000),
                ("limite_global", limite_global, 1, 1000000),
                ("duracion_bloqueo", duracion_bloqueo, 0, 86400 * 7),
                ("umbral_puertos", umbral_puertos, 0, 65535),
            ):
                if valor is not None:
                    try:
                        cfg[nombre] = max(minimo, min(maximo, int(valor)))
                    except (TypeError, ValueError) as exc:
                        raise ValueError(f"Valor inválido para {nombre}") from exc
            for nombre, valor, minimo, maximo in (
                ("ventana_conexiones", ventana_conexiones, 0.5, 300.0),
                ("ventana_syn", ventana_syn, 0.5, 300.0),
                ("ventana_global", ventana_global, 0.5, 300.0),
            ):
                if valor is not None:
                    try:
                        cfg[nombre] = max(minimo, min(maximo, float(valor)))
                    except (TypeError, ValueError) as exc:
                        raise ValueError(f"Valor inválido para {nombre}") from exc
            if bloqueo_auto is not None:
                cfg["bloqueo_auto"] = bool(bloqueo_auto)
            _guardar_config(cfg)
            return self.estado()["config"]

    def config(self):
        self._cargar()
        with self._lock:
            return dict(self._config)

    def _purgar(self, ahora):
        if ahora - self._ultima_purga < 10.0 and len(self._conexiones) < 2000:
            return
        self._ultima_purga = ahora
        for dicc, ventana in (
            (self._conexiones, max(30.0, self._config["ventana_conexiones"] * 2)),
            (self._syn, max(30.0, self._config["ventana_syn"] * 2)),
        ):
            for ip in list(dicc.keys()):
                cola = dicc[ip]
                while cola and ahora - cola[0] > ventana:
                    cola.popleft()
                if not cola:
                    dicc.pop(ip, None)
        for ip in list(self._puertos.keys()):
            puertos = {p: ts for p, ts in self._puertos[ip].items()
                       if ahora - ts <= 30.0}
            if puertos:
                self._puertos[ip] = puertos
            else:
                self._puertos.pop(ip, None)
        while self._global and ahora - self._global[0] > max(
                10.0, self._config["ventana_global"] * 2):
            self._global.popleft()
        if len(self._cooldown) > 5000:
            self._cooldown = {k: v for k, v in self._cooldown.items()
                              if ahora - v < 120.0}
        if len(self._por_ip) > 5000:
            recorte = sorted(self._por_ip.items(), key=lambda x: -x[1])[:2000]
            self._por_ip = dict(recorte)

    def _puede_alertar(self, ip, tipo, ahora, cooldown=60.0):
        clave = (ip, tipo)
        if ahora - self._cooldown.get(clave, 0) < cooldown:
            return False
        self._cooldown[clave] = ahora
        return True

    def _bloquear(self, ip, motivo):
        if es_local(ip):
            return None
        if not self._config.get("bloqueo_auto", True):
            return None
        try:
            bloqueo = protection.bloquear_ip(
                ip, motivo=motivo,
                duracion=self._config.get("duracion_bloqueo", 900),
                origen="ddos")
        except Exception:
            bloqueo = None
        if bloqueo:
            with self._lock:
                self._stats["bloqueos"] += 1
            try:
                from system.logs import registro
                registro.agregar_evento(
                    "respuesta", "media", "IP bloqueada por mitigación DDoS",
                    f"Se bloqueó {ip} por {motivo} durante "
                    f"{self._config.get('duracion_bloqueo', 900) // 60} min.",
                    ip=ip, detalles={"motivo": motivo, "modo": "ddos"},
                )
            except Exception:
                pass
        return bloqueo

    def _alertar(self, ip, tipo, titulo, descripcion, detalles=None,
                 severidad="alta"):
        with self._lock:
            self._stats["alertas"] += 1
        try:
            from system.alerts import crear_alerta
            crear_alerta(
                "ddos", severidad, titulo, descripcion,
                ip=ip, detalles=detalles or {}, auto=False)
        except Exception:
            pass

    def _registrar_ultima(self, ip, tipo, permitido, motivo="", extra=None):
        self._ultimas.appendleft({
            "ts": time.time(),
            "hora": hora_texto(time.time()),
            "ip": ip,
            "tipo": tipo,
            "permitido": bool(permitido),
            "motivo": motivo,
            "extra": extra or {},
        })

    def _anotar(self, ip):
        with self._lock:
            self._por_ip[ip] = self._por_ip.get(ip, 0) + 1

    # ------------------------------------------------------------------ API
    def registrar_conexion(self, ip, puerto=None, protocolo="tcp"):
        """Rate-limit de conexiones. Devuelve True si se permite continuar."""
        self._cargar()
        ip = str(ip or "").strip()
        if not ip:
            return True
        config = self.config()
        if not config["habilitado"] or es_local(ip):
            return True
        ahora = time.time()
        with self._lock:
            self._purgar(ahora)
            self._stats["conexiones"] += 1
            cola = self._conexiones.setdefault(ip, deque())
            cola.append(ahora)
            ventana = config["ventana_conexiones"]
            while cola and ahora - cola[0] > ventana:
                cola.popleft()
            self._global.append(ahora)
            while self._global and ahora - self._global[0] > config["ventana_global"]:
                self._global.popleft()
            n_ip = len(cola)
            n_global = len(self._global)
            motivo = ""
            permitido = True
            if n_ip > config["limite_conexiones"]:
                permitido = False
                motivo = f"{n_ip} conexiones en {ventana:.0f}s (límite {config['limite_conexiones']})"
                self._stats["rechazadas"] += 1
                self._anotar(ip)
                alertar = self._puede_alertar(ip, "conexiones", ahora)
            else:
                alertar = False
            alertar_global = False
            if n_global > config["limite_global"]:
                if ahora - self._cooldown_global > 60.0:
                    self._cooldown_global = ahora
                    alertar_global = True
            if permitido:
                self._stats["permitidas"] += 1
            else:
                self._registrar_ultima(ip, "conexiones", False, motivo,
                                       {"conexiones": n_ip})
        if not permitido:
            auditoria.registrar(
                "bloquear", "ddos", protocolo=protocolo,
                ip_origen=ip, puerto_destino=puerto, aplicacion="rate-limit",
                regla="limite_conexiones", motivo=motivo, severidad="alta",
                detalles={"conexiones": n_ip, "ventana": ventana})
            if alertar:
                self._bloquear(ip, "Flood de conexiones (rate-limit)")
                self._alertar(
                    ip, "conexiones",
                    "Posible ataque DDoS: flood de conexiones",
                    f"{ip} superó el límite de {config['limite_conexiones']} "
                    f"conexiones en {ventana:.0f}s ({n_ip} conexiones).",
                    detalles={"conexiones": n_ip, "ventana": ventana,
                              "limite": config["limite_conexiones"]},
                    severidad="alta")
            return False
        if alertar_global:
            auditoria.registrar(
                "bloquear", "ddos", protocolo=protocolo,
                aplicacion="rate-limit", regla="limite_global",
                motivo=f"{n_global} conexiones globales en ventana",
                severidad="critica",
                detalles={"conexiones": n_global,
                          "ventana": config["ventana_global"]})
            self._alertar(
                None, "global",
                "Posible ataque DDoS distribuido",
                f"Se detectaron {n_global} conexiones en "
                f"{config['ventana_global']:.1f}s desde múltiples orígenes.",
                detalles={"conexiones": n_global,
                          "ventana": config["ventana_global"]},
                severidad="critica")
        return True

    def registrar_syn(self, ip, puerto=None):
        """Detección de SYN flood. Devuelve True si se permite procesar el SYN."""
        self._cargar()
        ip = str(ip or "").strip()
        if not ip:
            return True
        config = self.config()
        if not config["habilitado"] or es_local(ip):
            return True
        ahora = time.time()
        with self._lock:
            self._purgar(ahora)
            self._stats["syn"] += 1
            cola = self._syn.setdefault(ip, deque())
            cola.append(ahora)
            ventana = config["ventana_syn"]
            while cola and ahora - cola[0] > ventana:
                cola.popleft()
            n = len(cola)
            if puerto is not None:
                try:
                    p = int(puerto)
                except (TypeError, ValueError):
                    p = None
                if p is not None:
                    puertos = self._puertos.setdefault(ip, {})
                    puertos[p] = ahora
            motivo = ""
            permitido = True
            if n > config["limite_syn"]:
                permitido = False
                motivo = f"{n} SYN en {ventana:.0f}s (límite {config['limite_syn']})"
                self._stats["rechazadas"] += 1
                self._anotar(ip)
                alertar = self._puede_alertar(ip, "syn", ahora)
            else:
                alertar = False
            if permitido:
                self._stats["permitidas"] += 1
            else:
                self._registrar_ultima(ip, "syn", False, motivo, {"syn": n})
        if not permitido:
            auditoria.registrar(
                "bloquear", "ddos", protocolo="tcp", ip_origen=ip,
                puerto_destino=puerto, aplicacion="syn-flood",
                regla="limite_syn", motivo=motivo, severidad="alta",
                detalles={"syn": n, "ventana": ventana})
            if alertar:
                self._bloquear(ip, "Inundación SYN (SYN flood)")
                self._alertar(
                    ip, "syn", "Inundación SYN detectada",
                    f"{ip} envió {n} paquetes SYN en {ventana:.0f}s "
                    f"(límite {config['limite_syn']}).",
                    detalles={"syn": n, "ventana": ventana,
                              "limite": config["limite_syn"]},
                    severidad="alta")
            return False
        return True

    def evaluar_puertos(self, ip):
        """Devuelve el número de puertos distintos tocados recientemente."""
        self._cargar()
        ip = str(ip or "").strip()
        ahora = time.time()
        with self._lock:
            puertos = self._puertos.get(ip) or {}
            return sum(1 for ts in puertos.values() if ahora - ts <= 30.0)

    def reiniciar(self):
        with self._lock:
            self._conexiones.clear()
            self._syn.clear()
            self._puertos.clear()
            self._global.clear()
            self._cooldown.clear()
            self._por_ip.clear()
            self._ultimas.clear()
            self._stats = {
                "conexiones": 0, "syn": 0, "rechazadas": 0,
                "bloqueos": 0, "alertas": 0, "permitidas": 0,
            }
        return self.estado()

    def estado(self):
        self._cargar()
        ahora = time.time()
        with self._lock:
            self._purgar(ahora)
            activas = sum(len(c) for c in self._conexiones.values())
            syn_activos = sum(len(c) for c in self._syn.values())
            top = sorted(self._por_ip.items(), key=lambda x: (-x[1], x[0]))[:10]
            return {
                "config": dict(self._config),
                "estadisticas": dict(self._stats),
                "activas": {
                    "ips_con_conexiones": len(self._conexiones),
                    "conexiones_en_ventana": activas,
                    "ips_con_syn": len(self._syn),
                    "syn_en_ventana": syn_activos,
                    "global_en_ventana": len(self._global),
                },
                "top_ips": [{"ip": ip, "total": n} for ip, n in top],
                "ultimas": list(self._ultimas)[:25],
            }


def es_local(ip):
    from system.util import es_ip_local
    return es_ip_local(ip)


ddos = MitigacionDDoS()
