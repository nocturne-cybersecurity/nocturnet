"""Captura pasiva de SYN entrantes para detectar escaneos half-open (-sS).

El servidor TCP solo ve conexiones completadas; un escaneo SYN deja el
handshake a medias y nunca llega a ``accept()``. Este módulo escucha una copia
de los paquetes TCP entrantes con un socket crudo (requiere root/CAP_NET_RAW) y
pasa únicamente los SYN a puertos señuelo activos al detector. Si no hay
permisos o la plataforma no lo permite, se desactiva sin afectar al honeypot.
"""

import os
import re
import select
import socket
import struct
import threading
import time

from system import detector

_lock = threading.RLock()
_estado = {
    "activo": False,
    "motivo": "Sin inicializar",
    "paquetes": 0,
}
_socket = None
_hilo = None
_stop = threading.Event()
_puertos = frozenset()


def estado():
    with _lock:
        return dict(_estado)


def _poner_estado(activo, motivo):
    with _lock:
        _estado["activo"] = bool(activo)
        _estado["motivo"] = str(motivo)
    return estado()


def _ips_locales():
    """Lee las IPv4 locales para aceptar solo tráfico entrante a este equipo."""
    ips = set()
    try:
        with open("/proc/net/fib_trie", "r", encoding="ascii",
                  errors="ignore") as f:
            lineas = f.read().splitlines()
        for i, linea in enumerate(lineas[:-1]):
            m = re.match(
                r"^\s*[|+]\s*--\s*(\d{1,3}(?:\.\d{1,3}){3})\s*$", linea)
            if m and "host LOCAL" in lineas[i + 1]:
                ips.add(m.group(1))
    except OSError:
        pass
    return ips


def _parse_paquete(datos, puertos, ips_locales=None):
    """Devuelve (ip_origen, puerto_destino) si es un SYN a un puerto señuelo."""
    if len(datos) < 40:
        return None
    version_ihl = datos[0]
    if (version_ihl >> 4) != 4:
        return None
    ihl = (version_ihl & 0x0F) * 4
    if ihl < 20 or len(datos) < ihl + 20:
        return None
    if datos[9] != 6:  # TCP
        return None
    # Ignorar fragmentos distintos del primero (no traen cabecera TCP completa).
    frag = struct.unpack("!H", datos[6:8])[0]
    if frag & 0x1FFF:
        return None
    tcp = datos[ihl:ihl + 20]
    puerto_destino = struct.unpack("!H", tcp[2:4])[0]
    if puerto_destino not in puertos:
        return None
    flags = tcp[13]
    if (flags & 0x02) and not (flags & 0x10):  # SYN sin ACK
        ip_origen = socket.inet_ntoa(datos[12:16])
        ip_destino = socket.inet_ntoa(datos[16:20])
        if ips_locales and (ip_destino not in ips_locales
                            or ip_origen in ips_locales):
            return None
        return ip_origen, puerto_destino
    return None


def _bucle(sock, puertos):
    ips_locales = _ips_locales()
    proxima_actualizacion = time.monotonic() + 30.0
    while not _stop.is_set():
        if time.monotonic() >= proxima_actualizacion:
            ips_locales = _ips_locales()
            proxima_actualizacion = time.monotonic() + 30.0
        try:
            listos, _, _ = select.select([sock], [], [], 0.5)
        except (OSError, ValueError):
            break
        if not listos:
            continue
        try:
            datos, _ = sock.recvfrom(65535)
        except OSError:
            if _stop.is_set():
                break
            continue
        resultado = _parse_paquete(datos, puertos, ips_locales)
        if not resultado:
            continue
        ip_origen, puerto_destino = resultado
        with _lock:
            _estado["paquetes"] += 1
        try:
            from system.ngfw import ddos as ngfw_ddos
            if not ngfw_ddos.ddos.registrar_syn(ip_origen, puerto_destino):
                continue
        except Exception:
            pass
        detector.registrar_syn(ip_origen, puerto_destino)


def iniciar(puertos):
    """Inicia la captura pasiva para el conjunto de puertos indicado."""
    global _socket, _hilo, _puertos
    with _lock:
        if _estado["activo"]:
            return estado()
        _stop.clear()
        _puertos = frozenset(int(p) for p in puertos)
        if not _puertos:
            return _poner_estado(False, "Sin puertos señuelo activos")
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            return _poner_estado(
                False, "La captura de SYN requiere ejecutar con sudo")
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW,
                                 socket.IPPROTO_TCP)
        except OSError as exc:
            return _poner_estado(
                False, f"No se pudo abrir socket crudo: {exc}")
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
        except OSError:
            pass
        sock.setblocking(False)
        _socket = sock
        _estado["paquetes"] = 0
        _estado["activo"] = True
        _estado["motivo"] = "Captura de SYN activa"
        _hilo = threading.Thread(
            target=_bucle, args=(sock, _puertos), daemon=True,
            name="captura-syn",
        )
        _hilo.start()
        return estado()


def detener():
    global _socket, _hilo
    with _lock:
        _stop.set()
        sock = _socket
        hilo = _hilo
        _socket = None
        _hilo = None
        _estado["activo"] = False
        _estado["motivo"] = "Captura detenida"
    # El hilo sale en <= 0.5 s al ver _stop; se espera antes de cerrar el
    # socket para no cerrar un descriptor mientras select() lo está usando.
    if hilo is not None and hilo.is_alive():
        hilo.join(timeout=1.5)
    if sock is not None:
        try:
            sock.close()
        except OSError:
            pass
    return estado()
