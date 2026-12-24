"""Inspección con estado (stateful inspection): tabla de conexiones activas.

Rastrea conexiones TCP/UDP/ICMP para distinguir tráfico nuevo (NEW),
establecido (ESTABLISHED) y paquetes inválidos (sin SYN o respuestas sin
conexión previa), permitiendo que solo el tráfico de retorno legítimo pase.
"""

import threading
import time

from system.ngfw.paquetes import parsear_flags

MAX_CONEXIONES = 10000
TIMEOUT_TCP_NUEVA = 30.0
TIMEOUT_TCP_ESTABLECIDA = 300.0
TIMEOUT_TCP_CIERRE = 15.0
TIMEOUT_UDP = 60.0
TIMEOUT_ICMP = 30.0


def _clave(protocolo, src, sport, dst, dport):
    return (
        str(protocolo or "tcp").lower(),
        str(src or ""),
        int(sport) if sport is not None else None,
        str(dst or ""),
        int(dport) if dport is not None else None,
    )


def _clave_inversa(protocolo, src, sport, dst, dport):
    return _clave(protocolo, dst, dport, src, sport)


class TablaEstados:
    def __init__(self):
        self._lock = threading.RLock()
        self._conexiones = {}
        self._stats = {"nuevas": 0, "establecidas": 0, "invalidas": 0, "cerradas": 0}
        self._ultima_purga = 0.0

    def _timeout(self, proto, estado):
        proto = str(proto or "tcp").lower()
        if proto == "tcp":
            if estado == "new":
                return TIMEOUT_TCP_NUEVA
            if estado == "closing":
                return TIMEOUT_TCP_CIERRE
            return TIMEOUT_TCP_ESTABLECIDA
        if proto == "udp":
            return TIMEOUT_UDP
        return TIMEOUT_ICMP

    def _purgar(self, ahora):
        vencidas = [k for k, e in self._conexiones.items() if e["vence"] <= ahora]
        for k in vencidas:
            del self._conexiones[k]
        self._ultima_purga = ahora
        return len(vencidas)

    def limpiar(self):
        with self._lock:
            self._conexiones.clear()

    def buscar(self, protocolo, ip_origen, puerto_origen, ip_destino,
               puerto_destino):
        ahora = time.time()
        with self._lock:
            if ahora - self._ultima_purga > 5.0 or len(self._conexiones) > MAX_CONEXIONES:
                self._purgar(ahora)
            directa = _clave(protocolo, ip_origen, puerto_origen, ip_destino,
                             puerto_destino)
            inversa = _clave_inversa(protocolo, ip_origen, puerto_origen,
                                     ip_destino, puerto_destino)
            if directa in self._conexiones:
                entrada = self._conexiones[directa]
                direccion = "original"
            elif inversa in self._conexiones:
                entrada = self._conexiones[inversa]
                direccion = "respuesta"
            else:
                return None
            if entrada["vence"] <= ahora:
                del self._conexiones[entrada["clave"]]
                return None
            entrada["ultimo"] = ahora
            if entrada["estado"] == "new":
                entrada["estado"] = "established"
                self._stats["establecidas"] += 1
            entrada["vence"] = ahora + self._timeout(
                entrada["protocolo"], entrada["estado"])
            return {
                "entrada": dict(entrada),
                "direccion": direccion,
                "estado": entrada["estado"],
            }

    def registrar(self, protocolo, ip_origen, puerto_origen, ip_destino,
                  puerto_destino, estado="new", longitud=0):
        ahora = time.time()
        proto = str(protocolo or "tcp").lower()
        clave = _clave(proto, ip_origen, puerto_origen, ip_destino, puerto_destino)
        with self._lock:
            if len(self._conexiones) >= MAX_CONEXIONES:
                self._purgar(ahora)
                if len(self._conexiones) >= MAX_CONEXIONES:
                    # Elimina la conexión más antigua para hacer sitio.
                    vieja = min(self._conexiones, key=lambda k: self._conexiones[k]["ultimo"])
                    self._conexiones.pop(vieja, None)
            entrada = {
                "clave": clave,
                "protocolo": proto,
                "ip_origen": str(ip_origen or ""),
                "puerto_origen": int(puerto_origen) if puerto_origen is not None else None,
                "ip_destino": str(ip_destino or ""),
                "puerto_destino": int(puerto_destino) if puerto_destino is not None else None,
                "estado": estado,
                "creado": ahora,
                "ultimo": ahora,
                "vence": ahora + self._timeout(proto, estado),
                "paquetes": 1,
                "bytes": int(longitud or 0),
            }
            self._conexiones[clave] = entrada
            self._stats["nuevas"] += 1
            return dict(entrada)

    def procesar(self, protocolo, ip_origen, puerto_origen, ip_destino,
                 puerto_destino, flags=None, longitud=0):
        """Clasifica un paquete como existing, new o invalid."""
        proto = str(protocolo or "tcp").lower()
        existente = self.buscar(proto, ip_origen, puerto_origen, ip_destino,
                                puerto_destino)
        if existente:
            with self._lock:
                entrada = self._conexiones.get(existente["entrada"]["clave"])
                if entrada:
                    entrada["paquetes"] += 1
                    entrada["bytes"] += int(longitud or 0)
                    if proto == "tcp":
                        f = parsear_flags(flags or {})
                        if f.get("rst"):
                            self._conexiones.pop(entrada["clave"], None)
                            self._stats["cerradas"] += 1
                            entrada["estado"] = "closed"
                        elif f.get("fin") and entrada["estado"] != "closing":
                            entrada["estado"] = "closing"
                            entrada["vence"] = time.time() + TIMEOUT_TCP_CIERRE
            return {
                "estado": "established",
                "existente": True,
                "direccion": existente["direccion"],
                "entrada": existente["entrada"],
                "permitido": True,
            }

        if proto == "tcp" and flags is not None:
            f = parsear_flags(flags)
            if f.get("rst") or f.get("fin") or f.get("ack") or not f.get("syn"):
                with self._lock:
                    self._stats["invalidas"] += 1
                return {
                    "estado": "invalid",
                    "existente": False,
                    "direccion": None,
                    "entrada": None,
                    "permitido": False,
                    "motivo": "Paquete TCP sin SYN o sin conexión establecida",
                }
        elif proto == "tcp" and flags is None:
            # Sin flags explícitos se asume un intento de nueva conexión.
            pass
        return {
            "estado": "new",
            "existente": False,
            "direccion": None,
            "entrada": None,
            "permitido": True,
        }

    def cerrar(self, protocolo, ip_origen, puerto_origen, ip_destino,
               puerto_destino):
        with self._lock:
            for clave in (
                _clave(protocolo, ip_origen, puerto_origen, ip_destino, puerto_destino),
                _clave_inversa(protocolo, ip_origen, puerto_origen, ip_destino, puerto_destino),
            ):
                if clave in self._conexiones:
                    del self._conexiones[clave]
                    self._stats["cerradas"] += 1
                    return True
        return False

    def estadisticas(self, muestra=40):
        ahora = time.time()
        with self._lock:
            self._purgar(ahora)
            conteo = {"new": 0, "established": 0, "closing": 0}
            for entrada in self._conexiones.values():
                conteo[entrada["estado"]] = conteo.get(entrada["estado"], 0) + 1
            recientes = sorted(
                self._conexiones.values(), key=lambda e: -e["ultimo"])[:muestra]
            lista = [{
                "protocolo": e["protocolo"],
                "ip_origen": e["ip_origen"],
                "puerto_origen": e["puerto_origen"],
                "ip_destino": e["ip_destino"],
                "puerto_destino": e["puerto_destino"],
                "estado": e["estado"],
                "edad": max(0.0, round(ahora - e["creado"], 1)),
                "vence": max(0.0, round(e["vence"] - ahora, 1)),
                "paquetes": e["paquetes"],
                "bytes": e["bytes"],
            } for e in recientes]
            return {
                "total": len(self._conexiones),
                "maximo": MAX_CONEXIONES,
                "por_estado": conteo,
                "estadisticas": dict(self._stats),
                "conexiones": lista,
            }


estado_conexiones = TablaEstados()
