"""Terminación VPN del NGFW: WireGuard, OpenVPN e IPsec/strongSwan.

La configuración se guarda en SQLite (claves y PSK enmascarados en la API).
La aplicación real de túneles requiere root y las herramientas del sistema
(``wg``/``wg-quick``, ``openvpn``, ``swanctl``). Si faltan permisos o binarios,
la configuración se conserva y se devuelve un motivo claro sin lanzar errores
que rompan el panel ni el honeypot.
"""

import base64
import ipaddress
import json
import os
import re
import shutil
import subprocess
import threading
import time

from system import db
from system.util import hora_texto

CLAVE_CONFIG = "ngfw_vpn"
WG_DIR = os.environ.get("NOCTURNET_WG_DIR", "/etc/wireguard")
VPN_DIR = os.environ.get("NOCTURNET_VPN_DIR", "/etc/nocturnet/vpn")

_RE_IFACE = re.compile(r"^[A-Za-z0-9_=+.-]{1,15}$")
_RE_NOMBRE = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
_RE_PROPUESTA = re.compile(r"^[A-Za-z0-9_,=-]{3,160}$")
_RE_RUTA = re.compile(r"^/[A-Za-z0-9_./-]{1,240}$")
_RE_PSK = re.compile(r"^[A-Za-z0-9_+=./:@-]{8,160}$")
_RE_HOST = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
_CIFRADOS_OVPN = (
    "AES-256-GCM", "AES-192-GCM", "AES-128-GCM", "CHACHA20-POLY1305",
)

CONFIG_DEFECTO = {
    "wireguard": {
        "habilitado": False,
        "interfaz": "wg-nocturnet",
        "puerto": 51820,
        "direccion": "10.66.66.1/24",
        "endpoint": "",
        "dns": "1.1.1.1",
        "mtu": 1420,
        "clave_privada": "",
        "clave_publica": "",
        "peers": [],
    },
    "openvpn": {
        "habilitado": False,
        "puerto": 1194,
        "protocolo": "udp",
        "subred": "10.8.0.0/24",
        "cifrado": "AES-256-GCM",
        "ca": "",
        "certificado": "",
        "clave_certificado": "",
        "dh": "",
        "extra": "",
    },
    "ipsec": {
        "habilitado": False,
        "gateway": "",
        "psk": "",
        "subred_local": "192.168.0.0/16",
        "subred_remota": "10.0.0.0/8",
        "propuesta": "aes256-sha256-modp2048",
        "interfaz": "wan",
    },
}

_ESTADO_INICIAL = {
    "wireguard": {"aplicado": False, "motivo": "Sin aplicar", "ultima": None},
    "openvpn": {"aplicado": False, "motivo": "Sin aplicar", "ultima": None},
    "ipsec": {"aplicado": False, "motivo": "Sin aplicar", "ultima": None},
}


def _cargar_config():
    valor = db.obtener_config(CLAVE_CONFIG)
    config = json.loads(json.dumps(CONFIG_DEFECTO))
    if valor:
        try:
            dato = json.loads(valor)
            if isinstance(dato, dict):
                for seccion in ("wireguard", "openvpn", "ipsec"):
                    if isinstance(dato.get(seccion), dict):
                        for clave, val in dato[seccion].items():
                            if clave in config[seccion]:
                                config[seccion][clave] = val
        except (TypeError, ValueError):
            pass
    # Normalizar peers de WireGuard
    peers = config["wireguard"].get("peers")
    if not isinstance(peers, list):
        peers = []
    config["wireguard"]["peers"] = [p for p in peers
                                    if isinstance(p, dict)]
    return config


def _guardar_config(config):
    try:
        db.guardar_config(
            CLAVE_CONFIG, json.dumps(config, ensure_ascii=False, separators=(",", ":")))
    except Exception:
        pass


def _validar_interfaz(valor):
    texto = str(valor or "").strip()
    if not _RE_IFACE.match(texto) or texto in (".", ".."):
        raise ValueError("Interfaz WireGuard inválida (máx. 15, letras/números/_=+.-)")
    return texto


def _validar_puerto(valor):
    try:
        p = int(valor)
    except (TypeError, ValueError) as exc:
        raise ValueError("Puerto inválido") from exc
    if not 1 <= p <= 65535:
        raise ValueError("Puerto fuera de rango (1-65535)")
    return p


def _validar_cidr(valor, nombre="CIDR"):
    try:
        red = ipaddress.ip_network(str(valor or "").strip(), strict=False)
    except ValueError as exc:
        raise ValueError(f"{nombre} inválido") from exc
    return str(red)


def _validar_clave_wg(valor, nombre="clave"):
    texto = str(valor or "").strip()
    try:
        datos = base64.b64decode(texto, validate=True)
    except Exception as exc:
        raise ValueError(f"{nombre} de WireGuard inválida (Base64)") from exc
    if len(datos) != 32:
        raise ValueError(f"{nombre} de WireGuard inválida (debe tener 32 bytes)")
    return texto


def _validar_host(valor, nombre="host"):
    texto = str(valor or "").strip()
    if not texto or len(texto) > 253:
        raise ValueError(f"{nombre} inválido")
    try:
        ipaddress.ip_address(texto)
        return texto
    except ValueError:
        pass
    if not _RE_HOST.match(texto):
        raise ValueError(f"{nombre} inválido")
    return texto


def _validar_ruta(valor, nombre="ruta"):
    texto = str(valor or "").strip()
    if not texto:
        return ""
    if not _RE_RUTA.match(texto) or ".." in texto.split("/"):
        raise ValueError(f"{nombre} inválida (debe ser una ruta absoluta)")
    return texto


def _validar_extra_openvpn(texto):
    valor = str(texto or "").strip()
    if not valor:
        return ""
    if "\x00" in valor or len(valor) > 4000:
        raise ValueError("Opciones extra de OpenVPN inválidas")
    permitidas = (
        "push", "route", "redirect-gateway", "client-to-client",
        "duplicate-cn", "max-clients", "keepalive", "verb", "mute",
        "topology", "data-ciphers", "tls-version-min", "user", "group",
        "tls-crypt", "tls-auth", "key-direction", "crl-verify",
    )
    lineas = []
    for linea in valor.splitlines():
        limpia = linea.strip()
        if not limpia:
            continue
        directiva = limpia.split()[0].lower()
        if directiva not in permitidas:
            raise ValueError(f"Directiva OpenVPN no permitida: {directiva}")
        if any(ord(c) < 32 for c in limpia):
            raise ValueError("Opción extra de OpenVPN inválida")
        lineas.append(limpia)
    return "\n".join(lineas)


def _ejecutar(args, timeout=10, stdin=None):
    env = dict(os.environ, LC_ALL="C", LANG="C")
    try:
        res = subprocess.run(
            args, input=stdin, capture_output=True, text=True,
            timeout=timeout, env=env, check=False)
        return res.returncode, (res.stdout or "").strip(), (res.stderr or "").strip()
    except Exception as exc:
        return 127, "", str(exc)


def _herramienta(nombre):
    return shutil.which(nombre) or ""


def _es_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _enmascarar(valor):
    texto = str(valor or "")
    if not texto:
        return ""
    return "••••••••"


class GestorVPN:
    def __init__(self):
        self._lock = threading.RLock()
        self._config = None
        self._estado = json.loads(json.dumps(_ESTADO_INICIAL))
        self._proc_openvpn = None
        self._wg_estado = {}
        self._wg_motivo = ""
        self._wg_cache = (0.0, None)
        self._wg_cache_iface = ""

    def _cargar(self):
        with self._lock:
            if self._config is None:
                self._config = _cargar_config()

    def config(self):
        self._cargar()
        with self._lock:
            return json.loads(json.dumps(self._config))

    # ------------------------------------------------------------------ configurar
    def configurar(self, seccion, datos):
        self._cargar()
        seccion = str(seccion or "").strip().lower()
        datos = datos or {}
        if seccion not in ("wireguard", "openvpn", "ipsec"):
            raise ValueError("Sección VPN inválida")
        with self._lock:
            cfg = self._config[seccion]
            if seccion == "wireguard":
                if "interfaz" in datos:
                    cfg["interfaz"] = _validar_interfaz(datos["interfaz"])
                if "puerto" in datos:
                    cfg["puerto"] = _validar_puerto(datos["puerto"])
                if "direccion" in datos:
                    cfg["direccion"] = _validar_cidr(datos["direccion"], "Dirección")
                if "endpoint" in datos:
                    endpoint = str(datos["endpoint"] or "").strip()
                    if endpoint:
                        host = endpoint
                        if endpoint.startswith("["):
                            if "]" not in endpoint:
                                raise ValueError("Endpoint IPv6 inválido")
                            host = endpoint[1:endpoint.index("]")]
                        elif endpoint.count(":") == 1:
                            host, _, puerto_txt = endpoint.partition(":")
                            _validar_puerto(puerto_txt)
                        _validar_host(host, "Endpoint")
                    cfg["endpoint"] = endpoint
                if "dns" in datos:
                    dns = str(datos["dns"] or "").strip()
                    if dns:
                        _validar_host(dns, "DNS")
                    cfg["dns"] = dns
                if "mtu" in datos:
                    try:
                        mtu = int(datos["mtu"] or 1420)
                    except (TypeError, ValueError) as exc:
                        raise ValueError("MTU inválido") from exc
                    if mtu != 0 and not 1280 <= mtu <= 1500:
                        raise ValueError("MTU fuera de rango (0 o 1280-1500)")
                    cfg["mtu"] = mtu
                if "clave_privada" in datos:
                    priv = str(datos["clave_privada"] or "").strip()
                    cfg["clave_privada"] = _validar_clave_wg(
                        priv, "Clave privada") if priv else ""
                if "clave_publica" in datos:
                    pub = str(datos["clave_publica"] or "").strip()
                    cfg["clave_publica"] = _validar_clave_wg(
                        pub, "Clave pública") if pub else ""
                if "habilitado" in datos:
                    cfg["habilitado"] = bool(datos["habilitado"])
            elif seccion == "openvpn":
                if "puerto" in datos:
                    cfg["puerto"] = _validar_puerto(datos["puerto"])
                if "protocolo" in datos:
                    proto = str(datos["protocolo"] or "").strip().lower()
                    if proto not in ("udp", "tcp"):
                        raise ValueError("Protocolo OpenVPN inválido")
                    cfg["protocolo"] = proto
                if "subred" in datos:
                    cfg["subred"] = _validar_cidr(datos["subred"], "Subred")
                if "cifrado" in datos:
                    cifrado = str(datos["cifrado"] or "").strip().upper()
                    if cifrado not in _CIFRADOS_OVPN:
                        raise ValueError("Cifrado OpenVPN no permitido")
                    cfg["cifrado"] = cifrado
                for clave in ("ca", "certificado", "clave_certificado", "dh"):
                    if clave in datos:
                        cfg[clave] = _validar_ruta(datos[clave], clave)
                if "extra" in datos:
                    cfg["extra"] = _validar_extra_openvpn(datos["extra"])
                if "habilitado" in datos:
                    cfg["habilitado"] = bool(datos["habilitado"])
            else:  # ipsec
                if "gateway" in datos:
                    gateway = str(datos["gateway"] or "").strip()
                    cfg["gateway"] = _validar_host(gateway, "Gateway") if gateway else ""
                if "psk" in datos:
                    psk = str(datos["psk"] or "").strip()
                    if psk and not _RE_PSK.match(psk):
                        raise ValueError("PSK inválida (8-160 caracteres seguros)")
                    cfg["psk"] = psk
                if "subred_local" in datos:
                    cfg["subred_local"] = _validar_cidr(
                        datos["subred_local"], "Subred local")
                if "subred_remota" in datos:
                    cfg["subred_remota"] = _validar_cidr(
                        datos["subred_remota"], "Subred remota")
                if "propuesta" in datos:
                    propuesta = str(datos["propuesta"] or "").strip()
                    if not _RE_PROPUESTA.match(propuesta):
                        raise ValueError("Propuesta IPsec inválida")
                    cfg["propuesta"] = propuesta
                if "interfaz" in datos:
                    interfaz = str(datos["interfaz"] or "").strip()
                    if interfaz and not re.match(r"^[A-Za-z0-9_.-]{1,24}$", interfaz):
                        raise ValueError("Interfaz inválida")
                    cfg["interfaz"] = interfaz
                if "habilitado" in datos:
                    cfg["habilitado"] = bool(datos["habilitado"])
            _guardar_config(self._config)
            return self.estado()

    # ------------------------------------------------------------------ claves / peers
    def generar_claves(self):
        wg = _herramienta("wg")
        if not wg:
            raise RuntimeError("La herramienta 'wg' no está instalada")
        rc, priv, err = _ejecutar([wg, "genkey"], timeout=5)
        if rc != 0 or not priv:
            raise RuntimeError(f"No se pudo generar la clave: {err or priv}")
        rc, pub, err = _ejecutar([wg, "pubkey"], timeout=5, stdin=priv + "\n")
        if rc != 0 or not pub:
            raise RuntimeError(f"No se pudo derivar la clave pública: {err or pub}")
        return {
            "clave_privada": priv.strip(),
            "clave_publica": pub.strip(),
        }

    def agregar_peer(self, datos):
        self._cargar()
        datos = datos or {}
        nombre = str(datos.get("nombre") or "").strip()
        if not nombre or not _RE_NOMBRE.match(nombre):
            raise ValueError("Nombre de peer inválido (letras, números, _ . -)")
        clave = _validar_clave_wg(datos.get("clave_publica"), "Clave pública")
        ip_permitida = _validar_cidr(
            datos.get("ip_permitida") or "0.0.0.0/0", "IP permitida")
        psk = str(datos.get("preshared_key") or "").strip()
        if psk:
            psk = _validar_clave_wg(psk, "Preshared key")
        with self._lock:
            peers = self._config["wireguard"]["peers"]
            if any(p.get("nombre") == nombre for p in peers):
                raise ValueError("Ya existe un peer con ese nombre")
            if any(p.get("clave_publica") == clave for p in peers):
                raise ValueError("Ya existe un peer con esa clave pública")
            peer = {
                "id": max([int(p.get("id", 0)) for p in peers] + [0]) + 1,
                "nombre": nombre,
                "clave_publica": clave,
                "ip_permitida": ip_permitida,
                "preshared_key": psk,
                "activo": bool(datos.get("activo", True)),
                "creado": hora_texto(time.time()),
            }
            peers.append(peer)
            _guardar_config(self._config)
            visible = dict(peer)
            visible["preshared_key"] = "••••••••" if psk else ""
            return visible

    def eliminar_peer(self, peer_id):
        self._cargar()
        with self._lock:
            peers = self._config["wireguard"]["peers"]
            antes = len(peers)
            self._config["wireguard"]["peers"] = [
                p for p in peers if int(p.get("id", 0)) != int(peer_id)]
            if len(self._config["wireguard"]["peers"]) == antes:
                raise ValueError("Peer no encontrado")
            _guardar_config(self._config)
            return True

    # ------------------------------------------------------------------ render
    def _render_wireguard(self, cfg=None):
        cfg = cfg or self.config()["wireguard"]
        if not cfg.get("clave_privada"):
            raise ValueError("Falta la clave privada de WireGuard")
        lineas = [
            "[Interface]",
            f"Address = {cfg.get('direccion') or '10.66.66.1/24'}",
            f"ListenPort = {int(cfg.get('puerto') or 51820)}",
            f"PrivateKey = {cfg.get('clave_privada')}",
        ]
        if cfg.get("mtu"):
            lineas.append(f"MTU = {int(cfg['mtu'])}")
        if cfg.get("dns"):
            lineas.append(f"DNS = {cfg.get('dns')}")
        for peer in cfg.get("peers") or []:
            if not peer.get("activo", True):
                continue
            lineas.extend([
                "",
                f"# {peer.get('nombre')}",
                "[Peer]",
                f"PublicKey = {peer.get('clave_publica')}",
                f"AllowedIPs = {peer.get('ip_permitida') or '0.0.0.0/0'}",
            ])
            if peer.get("preshared_key"):
                lineas.append(f"PresharedKey = {peer.get('preshared_key')}")
        return "\n".join(lineas) + "\n"

    def _render_openvpn(self, cfg=None):
        cfg = cfg or self.config()["openvpn"]
        try:
            red = ipaddress.IPv4Network(cfg.get("subred") or "10.8.0.0/24",
                                        strict=False)
        except ValueError as exc:
            raise ValueError("Subred OpenVPN inválida") from exc
        if not (cfg.get("ca") and cfg.get("certificado") and cfg.get("clave_certificado")):
            raise ValueError("Faltan las rutas de CA, certificado o clave")
        lineas = [
            f"port {int(cfg.get('puerto') or 1194)}",
            f"proto {cfg.get('protocolo') or 'udp'}",
            "dev tun",
            f"server {red.network_address} {red.netmask}",
            f"cipher {cfg.get('cifrado') or 'AES-256-GCM'}",
            "auth SHA256",
            "keepalive 10 120",
            "persist-key",
            "persist-tun",
            f"ca {cfg.get('ca')}",
            f"cert {cfg.get('certificado')}",
            f"key {cfg.get('clave_certificado')}",
        ]
        if cfg.get("dh"):
            lineas.append(f"dh {cfg.get('dh')}")
        else:
            lineas.append("dh none")
        if (cfg.get("protocolo") or "udp") == "udp":
            lineas.append("explicit-exit-notify 1")
        if cfg.get("extra"):
            lineas.extend(cfg["extra"].splitlines())
        return "\n".join(lineas) + "\n"

    def _render_ipsec(self, cfg=None):
        cfg = cfg or self.config()["ipsec"]
        if not cfg.get("gateway") or not cfg.get("psk"):
            raise ValueError("Faltan gateway o PSK de IPsec")
        gateway = _validar_host(cfg["gateway"], "Gateway")
        psk = cfg["psk"]
        if not _RE_PSK.match(psk):
            raise ValueError("PSK inválida")
        propuesta = cfg.get("propuesta") or "aes256-sha256-modp2048"
        if not _RE_PROPUESTA.match(propuesta):
            raise ValueError("Propuesta IPsec inválida")
        return (
            "connections {\n"
            "  nocturnet {\n"
            f"    remote_addrs = {gateway}\n"
            "    local { auth = psk; id = nocturnet }\n"
            "    remote { auth = psk; id = nocturnet }\n"
            "    version = 2\n"
            f"    proposals = {propuesta}\n"
            "    children {\n"
            "      nocturnet {\n"
            f"        local_ts = {cfg.get('subred_local') or '192.168.0.0/16'}\n"
            f"        remote_ts = {cfg.get('subred_remota') or '10.0.0.0/8'}\n"
            f"        esp_proposals = {propuesta}\n"
            "        start_action = trap\n"
            "      }\n"
            "    }\n"
            "  }\n"
            "}\n"
            "secrets {\n"
            "  ike-nocturnet {\n"
            "    id = nocturnet\n"
            f'    secret = "{psk}"\n'
            "  }\n"
            "}\n"
        )

    def _escribir_archivo(self, directorio, nombre, contenido):
        os.makedirs(directorio, exist_ok=True)
        ruta = os.path.join(directorio, nombre)
        tmp = ruta + f".tmp.{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(contenido)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, ruta)
        return ruta

    def _poner_estado(self, seccion, aplicado, motivo):
        with self._lock:
            self._estado[seccion] = {
                "aplicado": bool(aplicado),
                "motivo": str(motivo)[:240],
                "ultima": hora_texto(time.time()),
            }

    # ------------------------------------------------------------------ WireGuard
    def _wg_activo(self, interfaz):
        wg = _herramienta("wg")
        if not wg:
            return False
        rc, _, _ = _ejecutar([wg, "show", interfaz], timeout=5)
        return rc == 0

    def aplicar_wireguard(self):
        self._cargar()
        cfg = self.config()["wireguard"]
        interfaz = cfg["interfaz"]
        try:
            config_texto = self._render_wireguard(cfg)
        except ValueError as exc:
            self._poner_estado("wireguard", False, str(exc))
            return self.estado()
        if not _es_root():
            self._poner_estado(
                "wireguard", False,
                "Ejecuta Nocturnet con sudo para aplicar WireGuard; configuración guardada")
            return self.estado()
        wg_quick = _herramienta("wg-quick")
        if not wg_quick or not _herramienta("wg"):
            self._poner_estado("wireguard", False,
                               "wg/wg-quick no están instalados")
            return self.estado()
        try:
            ruta = self._escribir_archivo(WG_DIR, f"{interfaz}.conf", config_texto)
        except OSError as exc:
            self._poner_estado("wireguard", False,
                               f"No se pudo escribir la configuración: {exc}")
            return self.estado()
        try:
            if self._wg_activo(interfaz):
                _ejecutar([wg_quick, "down", interfaz], timeout=15)
            rc, out, err = _ejecutar([wg_quick, "up", interfaz], timeout=15)
            if rc != 0:
                self._poner_estado(
                    "wireguard", False,
                    "wg-quick rechazó el túnel: " + (err or out or "error")[:160])
            else:
                self._poner_estado("wireguard", True,
                                   f"Túnel WireGuard {interfaz} activo ({ruta})")
                with self._lock:
                    self._config["wireguard"]["habilitado"] = True
                    _guardar_config(self._config)
        except Exception as exc:
            self._poner_estado("wireguard", False, f"Error al aplicar WireGuard: {exc}")
        return self.estado()

    def detener_wireguard(self, persistir=False):
        self._cargar()
        cfg = self.config()["wireguard"]
        interfaz = cfg["interfaz"]
        if persistir:
            with self._lock:
                self._config["wireguard"]["habilitado"] = False
                _guardar_config(self._config)
        if not _es_root():
            self._poner_estado("wireguard", False,
                               "Sin permisos de root para detener el túnel")
            return self.estado()
        wg_quick = _herramienta("wg-quick")
        if not wg_quick:
            self._poner_estado("wireguard", False, "wg-quick no está instalado")
            return self.estado()
        rc, out, err = _ejecutar([wg_quick, "down", interfaz], timeout=15)
        if rc == 0 or not self._wg_activo(interfaz):
            self._poner_estado("wireguard", False, "Túnel WireGuard detenido")
        else:
            self._poner_estado("wireguard", False,
                               "No se pudo detener: " + (err or out)[:160])
        return self.estado()

    def _estado_wireguard_runtime(self, interfaz):
        ahora = time.time()
        with self._lock:
            ts, cache, iface = self._wg_cache[0], self._wg_cache[1], self._wg_cache_iface
            if cache is not None and iface == interfaz and ahora - ts < 5.0:
                return json.loads(json.dumps(cache))
        resultado = self._consultar_wireguard_runtime(interfaz)
        with self._lock:
            self._wg_cache = (ahora, json.loads(json.dumps(resultado)), interfaz)
        return resultado

    def _consultar_wireguard_runtime(self, interfaz):
        wg = _herramienta("wg")
        if not wg:
            return {"disponible": False, "motivo": "wg no instalado",
                    "interfaz": interfaz, "peers": []}
        rc, out, err = _ejecutar([wg, "show", interfaz, "dump"], timeout=5)
        if rc != 0:
            return {"disponible": True, "activo": False,
                    "motivo": (err or out or "Interfaz no activa")[:160],
                    "interfaz": interfaz, "peers": []}
        peers = []
        for i, linea in enumerate(out.splitlines()):
            if i == 0:
                continue
            partes = linea.split("\t")
            if len(partes) < 8:
                continue
            try:
                handshake = int(partes[4])
            except (TypeError, ValueError):
                handshake = 0
            peers.append({
                "clave_publica": partes[0],
                "endpoint": partes[2] or "",
                "ip_permitida": partes[3] or "",
                "ultimo_handshake": hora_texto(handshake) if handshake else "—",
                "recibido": partes[5],
                "enviado": partes[6],
            })
        return {"disponible": True, "activo": True,
                "motivo": "Interfaz activa", "interfaz": interfaz,
                "peers": peers}

    # ------------------------------------------------------------------ OpenVPN
    def aplicar_openvpn(self):
        self._cargar()
        cfg = self.config()["openvpn"]
        try:
            texto = self._render_openvpn(cfg)
        except ValueError as exc:
            self._poner_estado("openvpn", False, str(exc))
            return self.estado()
        rutas = [cfg.get("ca"), cfg.get("certificado"), cfg.get("clave_certificado")]
        faltan = [r for r in rutas if not r or not os.path.isfile(r)]
        if faltan:
            self._poner_estado(
                "openvpn", False,
                "OpenVPN requiere archivos de CA, certificado y clave existentes")
            return self.estado()
        if not _es_root():
            self._poner_estado(
                "openvpn", False,
                "Ejecuta Nocturnet con sudo para aplicar OpenVPN; configuración guardada")
            return self.estado()
        openvpn = _herramienta("openvpn")
        if not openvpn:
            self._poner_estado("openvpn", False, "openvpn no está instalado")
            return self.estado()
        with self._lock:
            proc = self._proc_openvpn
            if proc is not None and proc.poll() is None:
                return self.estado()
        try:
            ruta = self._escribir_archivo(VPN_DIR, "openvpn-server.conf", texto)
            proc = subprocess.Popen(
                [openvpn, "--config", ruta], stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                env=dict(os.environ, LC_ALL="C", LANG="C"))
            with self._lock:
                self._proc_openvpn = proc
            time.sleep(0.4)
            if proc.poll() is not None:
                self._poner_estado(
                    "openvpn", False, f"OpenVPN terminó al iniciar (código {proc.returncode})")
            else:
                self._poner_estado("openvpn", True, f"OpenVPN activo (PID {proc.pid})")
                with self._lock:
                    self._config["openvpn"]["habilitado"] = True
                    _guardar_config(self._config)
        except Exception as exc:
            self._poner_estado("openvpn", False, f"Error al iniciar OpenVPN: {exc}")
        return self.estado()

    def detener_openvpn(self, persistir=False):
        self._cargar()
        if persistir:
            with self._lock:
                self._config["openvpn"]["habilitado"] = False
                _guardar_config(self._config)
        with self._lock:
            proc = self._proc_openvpn
            self._proc_openvpn = None
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
            except Exception:
                pass
        self._poner_estado("openvpn", False, "OpenVPN detenido")
        return self.estado()

    # ------------------------------------------------------------------ IPsec
    def aplicar_ipsec(self):
        self._cargar()
        cfg = self.config()["ipsec"]
        try:
            texto = self._render_ipsec(cfg)
        except ValueError as exc:
            self._poner_estado("ipsec", False, str(exc))
            return self.estado()
        if not _es_root():
            self._poner_estado(
                "ipsec", False,
                "Ejecuta Nocturnet con sudo para aplicar IPsec; configuración guardada")
            return self.estado()
        swanctl = _herramienta("swanctl")
        if not swanctl:
            self._poner_estado("ipsec", False, "strongSwan (swanctl) no está instalado")
            return self.estado()
        try:
            ruta = self._escribir_archivo(VPN_DIR, "swanctl.conf", texto)
            rc, out, err = _ejecutar(
                [swanctl, "--load-all", "--file", ruta], timeout=15)
            if rc != 0:
                self._poner_estado(
                    "ipsec", False,
                    "strongSwan rechazó la configuración: " + (err or out)[:160])
            else:
                self._poner_estado("ipsec", True, f"IPsec cargado en strongSwan ({ruta})")
                with self._lock:
                    self._config["ipsec"]["habilitado"] = True
                    _guardar_config(self._config)
        except Exception as exc:
            self._poner_estado("ipsec", False, f"Error al aplicar IPsec: {exc}")
        return self.estado()

    def detener_ipsec(self, persistir=False):
        self._cargar()
        if persistir:
            with self._lock:
                self._config["ipsec"]["habilitado"] = False
                _guardar_config(self._config)
        if _es_root() and _herramienta("swanctl"):
            _ejecutar([_herramienta("swanctl"), "--terminate", "--ike", "*"], timeout=10)
        self._poner_estado("ipsec", False, "IPsec detenido")
        return self.estado()

    # ------------------------------------------------------------------ orquestación
    def aplicar(self, seccion):
        seccion = str(seccion or "").strip().lower()
        if seccion == "wireguard":
            return self.aplicar_wireguard()
        if seccion == "openvpn":
            return self.aplicar_openvpn()
        if seccion == "ipsec":
            return self.aplicar_ipsec()
        raise ValueError("Sección VPN inválida")

    def detener(self, seccion):
        seccion = str(seccion or "").strip().lower()
        if seccion == "wireguard":
            return self.detener_wireguard(persistir=True)
        if seccion == "openvpn":
            return self.detener_openvpn(persistir=True)
        if seccion == "ipsec":
            return self.detener_ipsec(persistir=True)
        raise ValueError("Sección VPN inválida")

    def iniciar_auto(self):
        self._cargar()
        config = self.config()
        for seccion in ("wireguard", "openvpn", "ipsec"):
            if config[seccion].get("habilitado"):
                try:
                    self.aplicar(seccion)
                except Exception as exc:
                    self._poner_estado(seccion, False, f"Error: {exc}")

    def detener_todo(self):
        """Detiene los túneles en ejecución sin borrar la configuración."""
        try:
            self.detener_wireguard(persistir=False)
        except Exception:
            pass
        try:
            self.detener_openvpn(persistir=False)
        except Exception:
            pass
        try:
            self.detener_ipsec(persistir=False)
        except Exception:
            pass

    # ------------------------------------------------------------------ estado
    def estado(self):
        self._cargar()
        cfg = self.config()
        wg = cfg["wireguard"]
        peers_visibles = []
        for p in wg.get("peers") or []:
            item = dict(p)
            item["preshared_key"] = "••••••••" if p.get("preshared_key") else ""
            peers_visibles.append(item)
        wg_visible = dict(wg)
        wg_visible["peers"] = peers_visibles
        wg_visible["clave_privada_configurada"] = bool(wg.get("clave_privada"))
        wg_visible["clave_privada"] = (
            "••••••••" if wg.get("clave_privada") else "")
        try:
            wg_render = self._render_wireguard(wg).replace(
                wg.get("clave_privada") or "\x00", "••••••••")
        except ValueError:
            wg_render = ""
        ovpn = dict(cfg["openvpn"])
        try:
            ovpn_render = self._render_openvpn(cfg["openvpn"])
        except ValueError as exc:
            ovpn_render = f"# {exc}"
        ipsec = dict(cfg["ipsec"])
        ipsec["psk_configurada"] = bool(ipsec.get("psk"))
        ipsec["psk"] = "••••••••" if ipsec.get("psk") else ""
        try:
            ipsec_render = self._render_ipsec(cfg["ipsec"]).replace(
                cfg["ipsec"].get("psk") or "\x00", "••••••••")
        except ValueError as exc:
            ipsec_render = f"# {exc}"
        with self._lock:
            estado = json.loads(json.dumps(self._estado))
            proc = self._proc_openvpn
        if proc is not None:
            vivo = proc.poll() is None
            estado["openvpn"]["pid"] = proc.pid if vivo else None
            if not vivo and estado["openvpn"]["aplicado"]:
                estado["openvpn"]["aplicado"] = False
                estado["openvpn"]["motivo"] = "El proceso OpenVPN finalizó"
        wg_runtime = self._estado_wireguard_runtime(wg["interfaz"])
        return {
            "config": {
                "wireguard": wg_visible,
                "openvpn": ovpn,
                "ipsec": ipsec,
            },
            "estado": estado,
            "wireguard_runtime": wg_runtime,
            "configs": {
                "wireguard": wg_render,
                "openvpn": ovpn_render,
                "ipsec": ipsec_render,
            },
            "herramientas": {
                "wg": bool(_herramienta("wg")),
                "wg-quick": bool(_herramienta("wg-quick")),
                "openvpn": bool(_herramienta("openvpn")),
                "swanctl": bool(_herramienta("swanctl")),
            },
            "root": _es_root(),
            "nota": ("Los túneles reales requieren ejecutar Nocturnet con sudo y "
                     "las herramientas del sistema; sin ellas la configuración "
                     "se guarda pero no se aplica."),
        }


gestor = GestorVPN()
