"""Estado de protección del firewall: bloqueos y respuesta automática.

Los bloqueos y la configuración se guardan en SQLite para sobrevivir a reinicios.
"""

import threading
import time
from collections import deque

from system import db
from system.util import es_ip_local, ip_valida


class Proteccion:
    def __init__(self):
        self._lock = threading.RLock()
        self._protegido = True
        self._auto_respuesta = True
        self._bloqueos = {}  # ip -> dict
        self._historial = deque(maxlen=300)
        try:
            self._hidratar()
        except Exception:
            pass

    def _hidratar(self):
        with self._lock:
            valor = db.obtener_config("protegido")
            if valor is not None:
                self._protegido = valor == "1"
            valor = db.obtener_config("auto_respuesta")
            if valor is not None:
                self._auto_respuesta = valor == "1"
            ahora = time.time()
            for fila in db.consultar("SELECT * FROM bloqueos"):
                hasta = fila["hasta"]
                if hasta is not None and hasta <= ahora:
                    db.ejecutar("DELETE FROM bloqueos WHERE ip = ?", (fila["ip"],))
                    continue
                self._bloqueos[fila["ip"]] = {
                    "ip": fila["ip"],
                    "motivo": fila["motivo"] or "Actividad sospechosa",
                    "ts": fila["ts"] or ahora,
                    "hora": fila["hora"] or time.strftime("%H:%M:%S", time.localtime(ahora)),
                    "hasta": hasta,
                    "origen": fila["origen"] or "manual",
                    "intentos": fila["intentos"] or 0,
                }

    # ------------------------------------------------------------------ estado
    @property
    def protegido(self):
        with self._lock:
            return self._protegido

    @property
    def auto_respuesta(self):
        with self._lock:
            return self._auto_respuesta

    def configurar(self, protegido=None, auto_respuesta=None):
        with self._lock:
            if protegido is not None:
                self._protegido = bool(protegido)
                try:
                    db.guardar_config("protegido", "1" if self._protegido else "0")
                except Exception:
                    pass
            if auto_respuesta is not None:
                self._auto_respuesta = bool(auto_respuesta)
                try:
                    db.guardar_config("auto_respuesta", "1" if self._auto_respuesta else "0")
                except Exception:
                    pass
            return self.estado()

    def _purgar(self, ahora=None):
        ahora = ahora or time.time()
        vencidos = [ip for ip, b in self._bloqueos.items()
                    if b.get("hasta") and b["hasta"] <= ahora]
        for ip in vencidos:
            del self._bloqueos[ip]
            try:
                db.ejecutar("DELETE FROM bloqueos WHERE ip = ?", (ip,))
            except Exception:
                pass
        return vencidos

    # ------------------------------------------------------------------ bloqueos
    def bloquear_ip(self, ip, motivo="Actividad sospechosa", duracion=600,
                    origen="manual"):
        """Bloquea una IP. duracion en segundos (0 o None = permanente).

        Nunca bloquea loopback ni redes privadas locales.
        """
        ip = str(ip or "").strip()
        if not ip_valida(ip):
            raise ValueError("Dirección IP inválida")
        if es_ip_local(ip):
            return None
        ahora = time.time()
        with self._lock:
            self._purgar(ahora)
            hasta = (ahora + duracion) if duracion else None
            existente = self._bloqueos.get(ip)
            if existente:
                existente.update({
                    "motivo": motivo or existente.get("motivo", ""),
                    "ts": ahora,
                    "hora": time.strftime("%H:%M:%S", time.localtime(ahora)),
                    "hasta": hasta,
                    "origen": origen,
                })
                bloqueo = dict(existente)
                try:
                    db.ejecutar(
                        "INSERT INTO bloqueos (ip, motivo, ts, hora, hasta, origen, intentos) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT(ip) DO UPDATE SET motivo = excluded.motivo, "
                        "ts = excluded.ts, hora = excluded.hora, hasta = excluded.hasta, "
                        "origen = excluded.origen",
                        (ip, bloqueo["motivo"], bloqueo["ts"], bloqueo["hora"],
                         bloqueo["hasta"], bloqueo["origen"], bloqueo["intentos"]),
                    )
                except Exception:
                    pass
                return bloqueo
            bloqueo = {
                "ip": ip,
                "motivo": motivo or "Actividad sospechosa",
                "ts": ahora,
                "hora": time.strftime("%H:%M:%S", time.localtime(ahora)),
                "hasta": hasta,
                "origen": origen,
                "intentos": 0,
            }
            self._bloqueos[ip] = bloqueo
            self._historial.appendleft({"accion": "bloqueo", "ip": ip, "ts": ahora,
                                        "origen": origen, "motivo": bloqueo["motivo"]})
            try:
                db.insertar(
                    "INSERT INTO bloqueos (ip, motivo, ts, hora, hasta, origen, intentos) "
                    "VALUES (?, ?, ?, ?, ?, ?, 0)",
                    (ip, bloqueo["motivo"], ahora, bloqueo["hora"], hasta, origen),
                )
            except Exception:
                pass
            return dict(bloqueo)

    def desbloquear_ip(self, ip):
        ip = str(ip or "").strip()
        with self._lock:
            if ip in self._bloqueos:
                del self._bloqueos[ip]
                self._historial.appendleft({
                    "accion": "desbloqueo", "ip": ip, "ts": time.time(),
                    "origen": "manual", "motivo": "Desbloqueo manual",
                })
                try:
                    db.ejecutar("DELETE FROM bloqueos WHERE ip = ?", (ip,))
                except Exception:
                    pass
                return True
        return False

    def esta_bloqueado(self, ip):
        with self._lock:
            if not self._protegido:
                return False
            self._purgar()
            return ip in self._bloqueos

    def registrar_intento(self, ip):
        with self._lock:
            b = self._bloqueos.get(ip)
            if b:
                b["intentos"] = b.get("intentos", 0) + 1
                try:
                    db.ejecutar("UPDATE bloqueos SET intentos = ? WHERE ip = ?",
                                (b["intentos"], ip))
                except Exception:
                    pass

    def listar_bloqueos(self):
        with self._lock:
            self._purgar()
            return sorted((dict(b) for b in self._bloqueos.values()),
                          key=lambda b: -b["ts"])

    def historial(self, limite=50):
        with self._lock:
            return list(self._historial)[:limite]

    def estado(self):
        with self._lock:
            self._purgar()
            bloqueos = sorted((dict(b) for b in self._bloqueos.values()),
                              key=lambda b: -b["ts"])
            return {
                "protegido": self._protegido,
                "auto_respuesta": self._auto_respuesta,
                "total_bloqueados": len(bloqueos),
                "bloqueos": bloqueos[:500],
                "historial": list(self._historial)[:40],
            }


proteccion = Proteccion()


def bloquear_ip(ip, motivo="Actividad sospechosa", duracion=600, origen="manual"):
    return proteccion.bloquear_ip(ip, motivo, duracion, origen)


def desbloquear_ip(ip):
    return proteccion.desbloquear_ip(ip)


def esta_bloqueado(ip):
    return proteccion.esta_bloqueado(ip)


def registrar_intento(ip):
    return proteccion.registrar_intento(ip)


def listar_bloqueos():
    return proteccion.listar_bloqueos()


def estado():
    return proteccion.estado()


def configurar(protegido=None, auto_respuesta=None):
    return proteccion.configurar(protegido, auto_respuesta)


def esta_protegido():
    return proteccion.protegido


def auto_respuesta_activa():
    return proteccion.auto_respuesta
