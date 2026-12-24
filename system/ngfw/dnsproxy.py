"""Proxy DNS con filtrado de dominios (sinkhole para dominios bloqueados).

Escucha en UDP (por defecto 127.0.0.1:5353 para no requerir root ni chocar con
un resolver del sistema). Las consultas permitidas se reenvían al servidor DNS
configurado; las bloqueadas reciben una respuesta sinkhole (0.0.0.0 / ::) o
NXDOMAIN, y quedan registradas en la auditoría.
"""

import json
import re
import select
import socket
import struct
import threading
import time
from collections import deque

from system import db
from system.ngfw import auditoria
from system.ngfw.dpi import extraer_dominio_dns
from system.ngfw.webfilter import filtro_web
from system.util import hora_texto

CLAVE_CONFIG = "ngfw_dnsproxy"

CONFIG_DEFECTO = {
    "activo": False,
    "host": "127.0.0.1",
    "puerto": 5353,
    "servidor": "1.1.1.1",
    "puerto_servidor": 53,
}

_RE_HOST = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


def _guardar_config(config):
    try:
        db.guardar_config(
            CLAVE_CONFIG, json.dumps(config, ensure_ascii=False, separators=(",", ":")))
    except Exception:
        pass


def _cargar_config():
    valor = db.obtener_config(CLAVE_CONFIG)
    config = dict(CONFIG_DEFECTO)
    if valor:
        try:
            dato = json.loads(valor)
            if isinstance(dato, dict):
                config.update(dato)
        except (TypeError, ValueError):
            pass
    config["activo"] = bool(config.get("activo"))
    try:
        config["puerto"] = int(config.get("puerto"))
        config["puerto_servidor"] = int(config.get("puerto_servidor"))
    except (TypeError, ValueError):
        config.update(CONFIG_DEFECTO)
    return config


def _fin_pregunta(datos):
    if len(datos) < 17:
        return None
    i = 12
    while i < len(datos):
        largo = datos[i]
        i += 1
        if largo == 0:
            if i + 4 <= len(datos):
                return i + 4
            return None
        if largo & 0xC0 or largo > 63 or i + largo > len(datos):
            return None
        i += largo
    return None


def construir_sinkhole(consulta, qtype=None):
    """Responde una consulta DNS bloqueada con 0.0.0.0 / :: o NXDOMAIN."""
    if len(consulta) < 12:
        return b""
    fin = _fin_pregunta(consulta)
    if fin is None:
        return b""
    ident = consulta[:2]
    flags_orig = int.from_bytes(consulta[2:4], "big")
    rd = flags_orig & 0x0100
    if qtype is None and fin >= 2:
        qtype = int.from_bytes(consulta[fin - 4:fin - 2], "big")
    pregunta = consulta[12:fin]
    if qtype == 1:
        flags = 0x8000 | 0x0080 | rd
        cabecera = ident + struct.pack("!HHHHH", flags, 1, 1, 0, 0)
        respuesta = (b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4)
                     + b"\x00\x00\x00\x00")
        return cabecera + pregunta + respuesta
    if qtype == 28:
        flags = 0x8000 | 0x0080 | rd
        cabecera = ident + struct.pack("!HHHHH", flags, 1, 1, 0, 0)
        respuesta = (b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 60, 16)
                     + b"\x00" * 16)
        return cabecera + pregunta + respuesta
    flags = 0x8000 | 0x0083 | rd
    cabecera = ident + struct.pack("!HHHHH", flags, 1, 0, 0, 0)
    return cabecera + pregunta


def construir_servfail(consulta):
    if len(consulta) < 12:
        return b""
    ident = consulta[:2]
    flags_orig = int.from_bytes(consulta[2:4], "big")
    flags = 0x8000 | 0x0082 | (flags_orig & 0x0100)
    return ident + struct.pack("!HHHHH", flags, 0, 0, 0, 0)


class ProxyDNS:
    def __init__(self):
        self._lock = threading.RLock()
        self._config = None
        self._socket = None
        self._hilo = None
        self._stop = threading.Event()
        self._error = None
        self._stats = {
            "consultas": 0, "bloqueadas": 0, "permitidas": 0,
            "reenviadas": 0, "errores": 0,
        }
        self._ultimas = deque(maxlen=30)
        self._cooldown_log = {}
        self._cooldown_alerta = {}

    def _cargar(self):
        with self._lock:
            if self._config is None:
                self._config = _cargar_config()

    @property
    def activo(self):
        with self._lock:
            return bool(self._socket is not None and self._hilo is not None
                        and self._hilo.is_alive())

    def _validar_host(self, host, permitir_dominio=True):
        texto = str(host or "").strip()
        if not texto:
            raise ValueError("Host inválido")
        if texto in ("localhost",):
            return texto
        try:
            socket.inet_aton(texto) if ":" not in texto else socket.inet_pton(socket.AF_INET6, texto)
            return texto
        except OSError:
            if permitir_dominio and _RE_HOST.match(texto):
                return texto
            raise ValueError("Host inválido")

    def _bucle(self, sock, config):
        try:
            while not self._stop.is_set():
                try:
                    listos, _, _ = select.select([sock], [], [], 0.5)
                except (OSError, ValueError):
                    break
                if not listos:
                    continue
                try:
                    datos, direccion = sock.recvfrom(4096)
                except OSError:
                    if self._stop.is_set():
                        break
                    continue
                if not datos:
                    continue
                self._procesar_consulta(sock, datos, direccion, config)
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _procesar_consulta(self, sock, datos, direccion, config):
        ip_cliente, puerto_cliente = direccion[0], direccion[1]
        dominio = extraer_dominio_dns(datos)
        with self._lock:
            self._stats["consultas"] += 1
        if not dominio:
            self._reenviar(sock, datos, direccion, config)
            return
        resultado = filtro_web.evaluar_dominio(dominio)
        if resultado["bloqueado"]:
            qtype = None
            fin = _fin_pregunta(datos)
            if fin:
                qtype = int.from_bytes(datos[fin - 4:fin - 2], "big")
            respuesta = construir_sinkhole(datos, qtype)
            with self._lock:
                self._stats["bloqueadas"] += 1
                self._registrar_ultima(ip_cliente, dominio, True,
                                       resultado.get("categoria") or "")
            auditoria.registrar(
                "bloquear", "webfilter", protocolo="udp",
                ip_origen=ip_cliente, puerto_origen=puerto_cliente,
                ip_destino=config["servidor"], puerto_destino=config["puerto_servidor"],
                zona_origen="local", aplicacion="dns", dominio=dominio,
                regla=resultado.get("coincidencia") or resultado.get("categoria"),
                motivo=resultado.get("motivo"), severidad="alta"
                if resultado.get("categoria") in ("malware", "phishing") else "media",
                longitud=len(datos),
                detalles={"resolver": "proxy-dns", "categoria": resultado.get("categoria"),
                          "respuesta": "sinkhole"})
            if respuesta:
                try:
                    sock.sendto(respuesta, direccion)
                except OSError:
                    pass
            self._notificar_bloqueo(ip_cliente, dominio, resultado)
        else:
            ahora = time.time()
            clave = (ip_cliente, dominio)
            with self._lock:
                self._stats["permitidas"] += 1
                loguear = ahora - self._cooldown_log.get(clave, 0) > 10.0
                if loguear:
                    self._cooldown_log[clave] = ahora
                    self._registrar_ultima(ip_cliente, dominio, False, "")
            if loguear:
                auditoria.registrar(
                    "permitir", "webfilter", protocolo="udp",
                    ip_origen=ip_cliente, puerto_origen=puerto_cliente,
                    ip_destino=config["servidor"], puerto_destino=config["puerto_servidor"],
                    zona_origen="local", aplicacion="dns", dominio=dominio,
                    regla="permitido", motivo=resultado.get("motivo"),
                    severidad="info", longitud=len(datos),
                    detalles={"resolver": "proxy-dns"})
            self._reenviar(sock, datos, direccion, config)

    def _reenviar(self, sock, datos, direccion, config):
        salida = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        salida.settimeout(2.0)
        try:
            salida.sendto(datos, (config["servidor"], int(config["puerto_servidor"])))
            respuesta, _ = salida.recvfrom(4096)
            with self._lock:
                self._stats["reenviadas"] += 1
            sock.sendto(respuesta, direccion)
        except Exception:
            with self._lock:
                self._stats["errores"] += 1
            try:
                sock.sendto(construir_servfail(datos), direccion)
            except OSError:
                pass
        finally:
            try:
                salida.close()
            except OSError:
                pass

    def _registrar_ultima(self, cliente, dominio, bloqueado, categoria):
        self._ultimas.appendleft({
            "hora": hora_texto(time.time()),
            "cliente": cliente,
            "dominio": dominio,
            "bloqueado": bloqueado,
            "categoria": categoria,
        })

    def _notificar_bloqueo(self, ip_cliente, dominio, resultado):
        categoria = resultado.get("categoria")
        if categoria not in ("malware", "phishing"):
            return
        ahora = time.time()
        with self._lock:
            if ahora - self._cooldown_alerta.get(dominio, 0) < 120.0:
                return
            self._cooldown_alerta[dominio] = ahora
        try:
            from system.alerts import crear_alerta
            crear_alerta(
                "webfilter", "alta",
                f"Dominio bloqueado: {dominio}",
                f"El filtro web bloqueó el dominio {dominio} ({resultado.get('motivo')}) "
                f"para el cliente {ip_cliente}.",
                ip=ip_cliente,
                detalles={"dominio": dominio, "categoria": categoria,
                          "coincidencia": resultado.get("coincidencia"),
                          "servicio": "dns"},
                auto=False,
            )
        except Exception:
            pass

    # ------------------------------------------------------------------ control
    def iniciar(self, host=None, puerto=None, servidor=None, puerto_servidor=None):
        self._cargar()
        with self._lock:
            if self.activo:
                return self.estado()
            config = dict(self._config)
            if host is not None:
                config["host"] = self._validar_host(host, permitir_dominio=False)
            if puerto is not None:
                config["puerto"] = int(puerto)
            if servidor is not None:
                config["servidor"] = self._validar_host(servidor)
            if puerto_servidor is not None:
                config["puerto_servidor"] = int(puerto_servidor)
            if not 1 <= config["puerto"] <= 65535:
                raise ValueError("Puerto local inválido")
            if not 1 <= config["puerto_servidor"] <= 65535:
                raise ValueError("Puerto del servidor DNS inválido")
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((config["host"], config["puerto"]))
            except OSError as exc:
                sock.close()
                self._error = f"No se pudo abrir {config['host']}:{config['puerto']}: {exc}"
                raise RuntimeError(self._error) from exc
            sock.setblocking(False)
            config["activo"] = True
            self._config = config
            _guardar_config(config)
            self._error = None
            self._stop.clear()
            self._socket = sock
            self._hilo = threading.Thread(
                target=self._bucle, args=(sock, dict(config)),
                daemon=True, name="ngfw-dnsproxy")
            self._hilo.start()
            return self.estado()

    def detener(self, guardar=True):
        self._cargar()
        with self._lock:
            sock = self._socket
            hilo = self._hilo
            self._socket = None
            self._hilo = None
            self._stop.set()
            if guardar:
                self._config["activo"] = False
                _guardar_config(self._config)
        if hilo is not None and hilo.is_alive():
            hilo.join(timeout=2.0)
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        return self.estado()

    def configurar(self, activo=None, host=None, puerto=None, servidor=None,
                   puerto_servidor=None):
        self._cargar()
        with self._lock:
            antes = dict(self._config)
            nuevo = dict(self._config)
            if host is not None:
                nuevo["host"] = self._validar_host(host, permitir_dominio=False)
            if puerto is not None:
                nuevo["puerto"] = int(puerto)
                if not 1 <= nuevo["puerto"] <= 65535:
                    raise ValueError("Puerto local inválido")
            if servidor is not None:
                nuevo["servidor"] = self._validar_host(servidor)
            if puerto_servidor is not None:
                nuevo["puerto_servidor"] = int(puerto_servidor)
                if not 1 <= nuevo["puerto_servidor"] <= 65535:
                    raise ValueError("Puerto del servidor DNS inválido")
            corriendo = self.activo
            if activo is False:
                self._config = nuevo
                _guardar_config(nuevo)
                return self.detener()
            cambio_endpoint = any(
                antes[k] != nuevo[k] for k in ("host", "puerto", "servidor", "puerto_servidor"))
            self._config = nuevo
            if activo is True or (corriendo and cambio_endpoint):
                if corriendo:
                    self.detener()
                try:
                    return self.iniciar()
                except Exception:
                    self._config["activo"] = False
                    _guardar_config(self._config)
                    raise
            _guardar_config(self._config)
            return self.estado()

    def iniciar_auto(self):
        self._cargar()
        if self._config.get("activo"):
            try:
                self.iniciar()
            except Exception as exc:
                self._error = str(exc)

    def estado(self):
        self._cargar()
        with self._lock:
            return {
                "activo": self.activo,
                "error": self._error,
                "config": dict(self._config),
                "estadisticas": dict(self._stats),
                "ultimas": list(self._ultimas),
            }


proxy_dns = ProxyDNS()
