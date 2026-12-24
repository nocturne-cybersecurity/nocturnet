"""Honeypot TCP: abre los puertos señuelo y pasa cada conexión al detector.

Escucha en todas las interfaces por defecto (NOCTURNET_HOST=127.0.0.1 para
limitar a localhost). No imprime nada en stdout para no romper la animación
del banner. Al iniciar, si se ejecuta como root y UFW está activo con política
entrante deny/reject, permite en UFW únicamente los puertos señuelo que hayan
quedado realmente abiertos; al detenerse retira esas reglas.
"""

import os
import selectors
import socket
import threading
import time

from services.servicios import SERVICIOS_SIMULADOS
from system import detector, firewall, protection, sniffer
from system.util import nombre_servicio

PUERTO_RESERVADO = 8000
MAX_ATENDIENDO = 512          # límite de conexiones simultáneas gestionadas

_lock = threading.RLock()
_selector = None
_stop = threading.Event()
_puertos_activos = []
_atendiendo = 0
_hilo_bucle = None
_hilo_firewall = None
_estado = {
    "iniciado": False,
    "host": "127.0.0.1",
    "puertos_activos": 0,
    "puertos_omitidos": 0,
    "puertos_privilegiados": 0,
    "error": None,
}


def _atender(conn, addr, puerto, banner):
    global _atendiendo
    ip = addr[0]
    try:
        if protection.esta_bloqueado(ip):
            detector.registrar_conexion(ip, puerto, b"", banner=banner,
                                        servicio=nombre_servicio(puerto))
            return
        if banner:
            try:
                conn.sendall(banner)
            except OSError:
                pass
        datos = b""
        try:
            conn.settimeout(1.2)
            datos = conn.recv(2048) or b""
            if datos:
                try:
                    conn.settimeout(0.2)
                    extra = conn.recv(2048)
                    if extra:
                        datos += extra
                except OSError:
                    pass
        except OSError:
            pass
        detector.registrar_conexion(ip, puerto, datos, banner=banner,
                                    servicio=nombre_servicio(puerto))
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass
        with _lock:
            _atendiendo = max(0, _atendiendo - 1)


def _bucle(sel):
    global _atendiendo
    try:
        while not _stop.is_set():
            try:
                eventos = sel.select(timeout=0.5)
            except Exception:
                if _stop.is_set():
                    break
                time.sleep(0.1)
                continue
            for key, _ in eventos:
                sock = key.fileobj
                try:
                    conn, addr = sock.accept()
                except OSError:
                    continue
                puerto = key.data
                # Mitigación DDoS / rate-limit por IP antes de crear el hilo.
                try:
                    from system.ngfw import ddos as ngfw_ddos
                    if not ngfw_ddos.ddos.registrar_conexion(
                            addr[0], puerto, protocolo="tcp"):
                        try:
                            conn.close()
                        except OSError:
                            pass
                        continue
                except Exception:
                    pass
                with _lock:
                    if _atendiendo >= MAX_ATENDIENDO:
                        try:
                            conn.close()
                        except OSError:
                            pass
                        continue
                    _atendiendo += 1
                banner = SERVICIOS_SIMULADOS.get(puerto, b"")
                try:
                    threading.Thread(
                        target=_atender, args=(conn, addr, puerto, banner),
                        daemon=True, name=f"senuelo-{puerto}",
                    ).start()
                except Exception:
                    with _lock:
                        _atendiendo = max(0, _atendiendo - 1)
                    try:
                        conn.close()
                    except OSError:
                        pass
            try:
                detector.procesar_pendientes()
            except Exception:
                pass
    finally:
        try:
            for key in list(sel.get_map().values()):
                try:
                    key.fileobj.close()
                except OSError:
                    pass
            sel.close()
        except Exception:
            pass


def _sincronizar_firewall(puertos, host):
    try:
        firewall.sincronizar(puertos, host)
    except Exception as exc:
        try:
            firewall.marcar_error(f"No se pudo sincronizar UFW: {exc}")
        except Exception:
            pass


def iniciar_honeypot(host=None, puertos=None, firewall_auto=True):
    """Abre los puertos señuelo. Devuelve el estado del servidor."""
    global _selector, _hilo_bucle, _hilo_firewall, _puertos_activos
    if host is None:
        host = os.environ.get("NOCTURNET_HOST", "0.0.0.0").strip() or "0.0.0.0"
    with _lock:
        if _estado["iniciado"]:
            return estado_servidor()
        _estado["iniciado"] = True
        _estado["host"] = host
        _stop.clear()

    sel = selectors.DefaultSelector()
    activos = []
    privilegiados = 0
    omitidos = 0
    candidatos = SERVICIOS_SIMULADOS.keys() if puertos is None else puertos
    for puerto in candidatos:
        if puerto == PUERTO_RESERVADO:
            omitidos += 1
            continue
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, puerto))
            sock.listen(16)
            sock.setblocking(False)
        except PermissionError:
            sock.close()
            privilegiados += 1
            continue
        except OSError:
            sock.close()
            omitidos += 1
            continue
        sel.register(sock, selectors.EVENT_READ, puerto)
        activos.append(int(puerto))

    with _lock:
        _selector = sel
        _puertos_activos = list(activos)
        _estado.update({
            "puertos_activos": len(activos),
            "puertos_omitidos": omitidos,
            "puertos_privilegiados": privilegiados,
        })

    _hilo_bucle = threading.Thread(
        target=_bucle, args=(sel,), daemon=True, name="servidor-senuelo")
    _hilo_bucle.start()

    # La captura pasiva de SYN (para escaneos -sS) no es imprescindible: si
    # no hay permisos simplemente queda desactivada sin afectar al honeypot.
    try:
        sniffer.iniciar(activos)
    except Exception:
        pass

    if firewall_auto and activos:
        _hilo_firewall = threading.Thread(
            target=_sincronizar_firewall,
            args=(list(activos), host),
            daemon=True, name="ufw-sync",
        )
        _hilo_firewall.start()
    elif firewall_auto:
        firewall.sincronizar([], host)

    return estado_servidor()


def detener_honeypot():
    """Detiene los sockets, la captura SYN y retira las reglas UFW propias."""
    global _selector, _hilo_bucle, _hilo_firewall
    with _lock:
        iniciado = _estado["iniciado"]
        if not iniciado:
            hilo_bucle = None
            hilo_fw = None
        else:
            _stop.set()
            hilo_bucle = _hilo_bucle
            hilo_fw = _hilo_firewall
    try:
        sniffer.detener()
    except Exception:
        pass
    if not iniciado:
        return estado_servidor()
    if hilo_bucle is not None and hilo_bucle.is_alive():
        hilo_bucle.join(timeout=2.0)
    if hilo_fw is not None and hilo_fw.is_alive():
        hilo_fw.join(timeout=10.0)
    try:
        firewall.limpiar()
    except Exception:
        pass
    with _lock:
        _selector = None
        _hilo_bucle = None
        _hilo_firewall = None
        _estado["iniciado"] = False
    return estado_servidor()


def estado_servidor():
    with _lock:
        return dict(_estado)
