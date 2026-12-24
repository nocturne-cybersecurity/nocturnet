"""Reenviador de puertos TCP/UDP en espacio de usuario para el NGFW.

Permite probar y usar el port forwarding (DNAT) sin privilegios de root,
escuchando en el puerto externo y reenviando el tráfico a la IP/puerto interno
de las reglas configuradas en ``nat.py``. Cada reenvío se registra en la
auditoría del NGFW. Si un puerto no se puede abrir (privilegiado u ocupado) se
guarda el error por regla sin afectar al resto.
"""

import select
import socket
import threading
import time

from system.ngfw import auditoria

TIMEOUT_CONEXION = 5.0
TIMEOUT_INACTIVO = 30.0


class _ReglaRuntime:
    def __init__(self, regla):
        self.regla = dict(regla)
        self.socket = None
        self.hilo = None
        self.error = None
        self.activa = False
        self.inicio = None
        self.conexiones = 0
        self.bytes_enviados = 0
        self.bytes_recibidos = 0
        self.clientes = set()
        self.detalle = ""

    def resumen(self):
        return {
            "id": self.regla.get("id"),
            "nombre": self.regla.get("nombre"),
            "protocolo": self.regla.get("protocolo"),
            "ip_externa": self.regla.get("ip_externa"),
            "puerto_externo": self.regla.get("puerto_externo"),
            "ip_interna": self.regla.get("ip_interna"),
            "puerto_interno": self.regla.get("puerto_interno"),
            "activa": bool(self.activa),
            "error": self.error,
            "detalle": self.detalle,
            "conexiones": self.conexiones,
            "bytes_enviados": self.bytes_enviados,
            "bytes_recibidos": self.bytes_recibidos,
            "inicio": self.inicio,
        }


class Reenviador:
    def __init__(self):
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._reglas = {}

    def _host_escucha(self, regla):
        ip = str(regla.get("ip_externa") or "0.0.0.0").strip()
        if ip in ("", "any", "*"):
            return "0.0.0.0"
        return ip

    def _auditar(self, regla, cliente, accion="permitir", motivo=None,
                 longitud=None):
        auditoria.registrar(
            accion, "portforward",
            protocolo=regla.get("protocolo"), ip_origen=cliente,
            ip_destino=regla.get("ip_interna"),
            puerto_destino=regla.get("puerto_interno"),
            aplicacion="dnat", regla=regla.get("nombre"),
            motivo=motivo or f"Reenvío {regla.get('puerto_externo')} → "
                             f"{regla.get('ip_interna')}:{regla.get('puerto_interno')}",
            severidad="info", longitud=longitud,
            detalles={"puerto_externo": regla.get("puerto_externo"),
                      "regla_id": regla.get("id")})

    # ------------------------------------------------------------------ TCP
    def _bucle_tcp(self, rt, sock):
        while not self._stop.is_set():
            try:
                listos, _, _ = select.select([sock], [], [], 0.5)
            except (OSError, ValueError):
                break
            if not listos:
                continue
            try:
                conn, addr = sock.accept()
            except OSError:
                if self._stop.is_set():
                    break
                continue
            rt.conexiones += 1
            hilo = threading.Thread(
                target=self._relay_tcp, args=(rt, conn, addr),
                daemon=True, name=f"ngfw-fwd-{rt.regla.get('id')}")
            hilo.start()

    def _relay_tcp(self, rt, cliente, addr):
        regla = rt.regla
        destino = None
        try:
            destino = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            destino.settimeout(TIMEOUT_CONEXION)
            destino.connect((str(regla["ip_interna"]), int(regla["puerto_interno"])))
            destino.setblocking(False)
            cliente.setblocking(False)
            self._auditar(regla, addr[0], "permitir")
            ultimo = time.time()
            while not self._stop.is_set():
                try:
                    r, _, _ = select.select([cliente, destino], [], [], 0.5)
                except (OSError, ValueError):
                    break
                if not r:
                    if time.time() - ultimo > TIMEOUT_INACTIVO:
                        break
                    continue
                for s in r:
                    try:
                        datos = s.recv(16384)
                    except (BlockingIOError, InterruptedError):
                        continue
                    except OSError:
                        datos = b""
                    if not datos:
                        return
                    ultimo = time.time()
                    otro = destino if s is cliente else cliente
                    try:
                        otro.sendall(datos)
                    except OSError:
                        return
                    if s is cliente:
                        rt.bytes_enviados += len(datos)
                    else:
                        rt.bytes_recibidos += len(datos)
        except Exception as exc:
            rt.error = f"Sin conexión con destino: {exc}"
            self._auditar(regla, addr[0], "bloquear",
                          motivo=f"No se pudo conectar al destino: {exc}")
        finally:
            for s in (cliente, destino):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass

    # ------------------------------------------------------------------ UDP
    def _bucle_udp(self, rt, sock):
        regla = rt.regla
        clientes = {}       # addr -> [socket_upstream, ultimo_ts]
        por_socket = {}     # socket_upstream -> addr
        try:
            while not self._stop.is_set():
                try:
                    listos, _, _ = select.select(
                        [sock] + list(por_socket.keys()), [], [], 0.5)
                except (OSError, ValueError):
                    break
                if not listos:
                    ahora = time.time()
                    for direccion, (up, ts) in list(clientes.items()):
                        if ahora - ts > TIMEOUT_INACTIVO:
                            try:
                                up.close()
                            except OSError:
                                pass
                            por_socket.pop(up, None)
                            clientes.pop(direccion, None)
                    continue
                for s in listos:
                    if s is sock:
                        try:
                            datos, direccion = sock.recvfrom(65535)
                        except OSError:
                            continue
                        entrada = clientes.get(direccion)
                        if entrada is None:
                            try:
                                up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                                up.settimeout(1.0)
                                up.connect((str(regla["ip_interna"]),
                                            int(regla["puerto_interno"])))
                            except OSError as exc:
                                rt.error = f"Sin conexión UDP con destino: {exc}"
                                continue
                            entrada = [up, time.time()]
                            clientes[direccion] = entrada
                            por_socket[up] = direccion
                            rt.conexiones += 1
                            self._auditar(regla, direccion[0], "permitir")
                        try:
                            entrada[0].send(datos)
                            entrada[1] = time.time()
                            rt.bytes_enviados += len(datos)
                        except OSError:
                            pass
                    else:
                        try:
                            datos = s.recv(65535)
                        except OSError:
                            continue
                        direccion = por_socket.get(s)
                        if direccion is None:
                            continue
                        entrada = clientes.get(direccion)
                        if entrada:
                            entrada[1] = time.time()
                        try:
                            sock.sendto(datos, direccion)
                            rt.bytes_recibidos += len(datos)
                        except OSError:
                            pass
        finally:
            for up, _ in clientes.values():
                try:
                    up.close()
                except OSError:
                    pass

    # ------------------------------------------------------------------ control
    def _iniciar_regla(self, regla):
        rt = _ReglaRuntime(regla)
        proto = str(regla.get("protocolo") or "tcp").lower()
        host = self._host_escucha(rt.regla)
        try:
            puerto = int(rt.regla.get("puerto_externo"))
            int(rt.regla.get("puerto_interno"))
            ip_destino = str(rt.regla.get("ip_interna") or "").strip()
            if not ip_destino:
                raise ValueError("IP interna vacía")
        except (TypeError, ValueError) as exc:
            rt.error = f"Regla inválida: {exc}"
            return rt
        tipo = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
        sock = socket.socket(socket.AF_INET, tipo)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        except OSError:
            pass
        try:
            sock.bind((host, puerto))
        except PermissionError:
            sock.close()
            rt.error = ("Permiso denegado (puerto privilegiado): usa sudo o "
                        "configura un puerto externo mayor de 1024")
            return rt
        except OSError as exc:
            sock.close()
            rt.error = f"No se pudo abrir {host}:{puerto}: {exc}"
            return rt
        if proto == "tcp":
            try:
                sock.listen(64)
            except OSError as exc:
                sock.close()
                rt.error = f"No se pudo escuchar en {host}:{puerto}: {exc}"
                return rt
        sock.settimeout(0.5)
        rt.socket = sock
        rt.activa = True
        rt.error = None
        rt.inicio = time.time()
        rt.detalle = f"Reenviando {proto} {host}:{puerto} → " \
                     f"{ip_destino}:{rt.regla['puerto_interno']}"
        objetivo = self._bucle_tcp if proto == "tcp" else self._bucle_udp
        rt.hilo = threading.Thread(
            target=objetivo, args=(rt, sock), daemon=True,
            name=f"ngfw-forward-{rt.regla.get('id')}")
        rt.hilo.start()
        return rt

    def iniciar(self, reglas=None):
        """Inicia el reenvío de todas las reglas activas (o de las indicadas)."""
        from system.ngfw import nat
        with self._lock:
            if self._reglas:
                return self.estado()
            self._stop.clear()
            if reglas is None:
                reglas = [r for r in nat.listar_port_forwards()
                          if r.get("activo", True)]
            for regla in reglas or []:
                if not isinstance(regla, dict):
                    continue
                rt = self._iniciar_regla(regla)
                self._reglas[int(regla.get("id", 0))] = rt
            return self.estado()

    def detener(self):
        with self._lock:
            self._stop.set()
            reglas = list(self._reglas.values())
            self._reglas = {}
        for rt in reglas:
            rt.activa = False
            if rt.socket is not None:
                try:
                    rt.socket.close()
                except OSError:
                    pass
            if rt.hilo is not None and rt.hilo.is_alive():
                rt.hilo.join(timeout=1.5)
        return self.estado()

    def reiniciar(self):
        self.detener()
        return self.iniciar()

    def estado(self):
        with self._lock:
            reglas = [rt.resumen() for rt in self._reglas.values()]
        activas = sum(1 for r in reglas if r["activa"])
        return {
            "corriendo": activas > 0,
            "total": len(reglas),
            "activas": activas,
            "reglas": reglas,
            "conexiones": sum(r["conexiones"] for r in reglas),
            "bytes_enviados": sum(r["bytes_enviados"] for r in reglas),
            "bytes_recibidos": sum(r["bytes_recibidos"] for r in reglas),
        }


reenviador = Reenviador()


def iniciar(reglas=None):
    return reenviador.iniciar(reglas)


def detener():
    return reenviador.detener()


def reiniciar():
    return reenviador.reiniciar()


def estado():
    return reenviador.estado()
