"""NAT (SNAT/masquerade y DNAT/port forwarding) con integración en nftables.

La configuración se guarda en SQLite. Si Nocturnet se ejecuta como root y
``nft`` está disponible, las reglas se aplican en una tabla propia
(``inet nocturnet_ngfw``) sin tocar las reglas del sistema ni UFW. Sin root o
sin herramientas se mantiene la configuración y se informa del motivo; los
reenvíos de puertos pueden funcionar en espacio de usuario (``forward.py``).
"""

import ipaddress
import json
import os
import re
import shutil
import subprocess
import threading
import time
from collections import deque
from urllib.parse import urlsplit

from system import db
from system.ngfw.dpi import normalizar_dominio
from system.util import hora_texto

CLAVE_CONFIG = "ngfw_nat"
TABLA_NFT = "nocturnet_ngfw"

CONFIG_DEFECTO = {
    "habilitado": False,
    "reenviador": False,
    "snat": [],
    "port_forwards": [],
}

_RE_INTERFAZ = re.compile(r"^[A-Za-z0-9_.:@-]{1,32}$")
_RE_NOMBRE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")


def _cargar_json():
    valor = db.obtener_config(CLAVE_CONFIG)
    config = json.loads(json.dumps(CONFIG_DEFECTO))
    if valor:
        try:
            dato = json.loads(valor)
            if isinstance(dato, dict):
                config["habilitado"] = bool(dato.get("habilitado", False))
                config["reenviador"] = bool(dato.get("reenviador", False))
                if isinstance(dato.get("snat"), list):
                    config["snat"] = [r for r in dato["snat"]
                                      if isinstance(r, dict)]
                if isinstance(dato.get("port_forwards"), list):
                    config["port_forwards"] = [r for r in dato["port_forwards"]
                                               if isinstance(r, dict)]
        except (TypeError, ValueError):
            pass
    return config


def _guardar(config):
    try:
        db.guardar_config(
            CLAVE_CONFIG, json.dumps(config, ensure_ascii=False, separators=(",", ":")))
    except Exception:
        pass


def _validar_interfaz(valor, requerida=False):
    texto = str(valor or "").strip()
    if not texto:
        if requerida:
            raise ValueError("La interfaz es obligatoria")
        return ""
    if not _RE_INTERFAZ.match(texto):
        raise ValueError("Nombre de interfaz inválido")
    return texto


def _validar_ipv4(texto, nombre):
    valor = str(texto or "").strip()
    try:
        addr = ipaddress.IPv4Address(valor)
    except ValueError as exc:
        raise ValueError(f"{nombre} inválida (se requiere IPv4)") from exc
    return str(addr)


def _validar_cidr_ipv4(texto):
    valor = str(texto or "").strip()
    try:
        red = ipaddress.IPv4Network(valor, strict=False)
    except ValueError as exc:
        raise ValueError("CIDR de origen inválido (IPv4)") from exc
    return str(red)


def _validar_puerto(valor, nombre):
    try:
        p = int(valor)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{nombre} inválido") from exc
    if not 1 <= p <= 65535:
        raise ValueError(f"{nombre} fuera de rango (1-65535)")
    return p


def _siguiente_id(items):
    return max([int(i.get("id", 0)) for i in items] + [0]) + 1


class NAT:
    def __init__(self):
        self._lock = threading.RLock()
        self._config = None
        self._sync = {
            "activo": False,
            "motivo": "Sin sincronizar",
            "reglas": 0,
            "ultima": None,
            "herramienta": "nft",
        }
        self._traducciones = deque(maxlen=40)
        self._stats = {
            "snat_aplicadas": 0,
            "dnat_aplicadas": 0,
            "sincronizaciones": 0,
            "errores_sync": 0,
        }
        self._nft = os.environ.get("NOCTURNET_NFT_BIN") or shutil.which("nft") or ""

    def _cargar(self):
        with self._lock:
            if self._config is None:
                self._config = _cargar_json()

    def config(self):
        self._cargar()
        with self._lock:
            return json.loads(json.dumps(self._config))

    # ------------------------------------------------------------------ global
    def configurar_global(self, habilitado=None, reenviador=None):
        self._cargar()
        with self._lock:
            if habilitado is not None:
                self._config["habilitado"] = bool(habilitado)
            if reenviador is not None:
                self._config["reenviador"] = bool(reenviador)
            _guardar(self._config)
        if habilitado is True:
            self.sincronizar_sistema()
        if habilitado is False:
            self.limpiar_sistema()
        if reenviador is not None:
            try:
                from system.ngfw import forward
                if reenviador:
                    forward.iniciar()
                else:
                    forward.detener()
            except Exception:
                pass
        return self.estado()

    # ------------------------------------------------------------------ SNAT
    def listar_snat(self):
        self._cargar()
        with self._lock:
            return [dict(r) for r in self._config["snat"]]

    def agregar_snat(self, datos):
        self._cargar()
        datos = datos or {}
        nombre = str(datos.get("nombre") or "").strip()
        if not nombre or len(nombre) > 64:
            raise ValueError("El nombre de la regla SNAT es obligatorio (máx. 64)")
        interfaz = _validar_interfaz(datos.get("interfaz"), requerida=False)
        cidr = _validar_cidr_ipv4(datos.get("cidr_origen"))
        tipo = str(datos.get("tipo") or "masquerade").strip().lower()
        if tipo not in ("masquerade", "snat"):
            raise ValueError("Tipo SNAT inválido (masquerade o snat)")
        ip_salida = ""
        if tipo == "snat":
            ip_salida = _validar_ipv4(datos.get("ip_salida"), "IP de salida")
        regla = {
            "id": None,
            "nombre": nombre,
            "interfaz": interfaz,
            "cidr_origen": cidr,
            "tipo": tipo,
            "ip_salida": ip_salida,
            "activo": bool(datos.get("activo", True)),
        }
        with self._lock:
            regla["id"] = _siguiente_id(self._config["snat"])
            self._config["snat"].append(regla)
            _guardar(self._config)
            return dict(regla)

    def eliminar_snat(self, regla_id):
        self._cargar()
        with self._lock:
            antes = len(self._config["snat"])
            self._config["snat"] = [
                r for r in self._config["snat"]
                if int(r.get("id", 0)) != int(regla_id)]
            if len(self._config["snat"]) == antes:
                raise ValueError("Regla SNAT no encontrada")
            _guardar(self._config)
            return True

    def traducir_salida(self, ip_origen, puerto_origen, ip_destino,
                        puerto_destino, protocolo="tcp", interfaz=None):
        """Aplica la primera regla SNAT/masquerade coincidente al origen."""
        self._cargar()
        try:
            addr = ipaddress.ip_address(str(ip_origen).strip())
        except ValueError:
            return None
        with self._lock:
            reglas = [r for r in self._config["snat"]
                      if r.get("activo", True)]
        for r in reglas:
            if interfaz and r.get("interfaz") and r["interfaz"] != interfaz:
                continue
            try:
                red = ipaddress.ip_network(r["cidr_origen"], strict=False)
            except (ValueError, KeyError):
                continue
            if addr.version != red.version or addr not in red:
                continue
            resultado = {
                "regla": r.get("nombre"),
                "tipo": r.get("tipo"),
                "ip_original": str(ip_origen),
                "puerto_original": puerto_origen,
                "ip_traducida": r.get("ip_salida") or str(ip_origen),
                "puerto_traducido": puerto_origen,
                "interfaz": r.get("interfaz") or "",
            }
            with self._lock:
                self._stats["snat_aplicadas"] += 1
                self._traducciones.appendleft({
                    "direccion": "salida", "regla": r.get("nombre"),
                    "origen": str(ip_origen), "destino": str(ip_destino),
                    "traducido_a": resultado["ip_traducida"],
                    "hora": hora_texto(time.time()),
                })
            return resultado
        return None

    # ------------------------------------------------------------------ DNAT / port forward
    def listar_port_forwards(self):
        self._cargar()
        with self._lock:
            return [dict(r) for r in self._config["port_forwards"]]

    def agregar_port_forward(self, datos):
        self._cargar()
        datos = datos or {}
        nombre = str(datos.get("nombre") or "").strip()
        if not nombre or len(nombre) > 64:
            raise ValueError("El nombre del reenvío es obligatorio (máx. 64)")
        protocolo = str(datos.get("protocolo") or "tcp").strip().lower()
        if protocolo not in ("tcp", "udp"):
            raise ValueError("Protocolo inválido (tcp o udp)")
        interfaz = _validar_interfaz(datos.get("interfaz"), requerida=False)
        ip_externa = str(datos.get("ip_externa") or "0.0.0.0").strip()
        if ip_externa in ("", "*", "any"):
            ip_externa = "0.0.0.0"
        ip_externa = _validar_ipv4(ip_externa, "IP externa")
        puerto_externo = _validar_puerto(datos.get("puerto_externo"), "Puerto externo")
        ip_interna = _validar_ipv4(datos.get("ip_interna"), "IP interna")
        puerto_interno = _validar_puerto(datos.get("puerto_interno"), "Puerto interno")
        if puerto_interno == puerto_externo and ip_interna in (
                "0.0.0.0", "127.0.0.1", ip_externa):
            raise ValueError("El reenvío apuntaría a sí mismo")
        regla = {
            "id": None,
            "nombre": nombre,
            "protocolo": protocolo,
            "interfaz": interfaz,
            "ip_externa": ip_externa,
            "puerto_externo": puerto_externo,
            "ip_interna": ip_interna,
            "puerto_interno": puerto_interno,
            "activo": bool(datos.get("activo", True)),
        }
        with self._lock:
            regla["id"] = _siguiente_id(self._config["port_forwards"])
            self._config["port_forwards"].append(regla)
            _guardar(self._config)
            return dict(regla)

    def eliminar_port_forward(self, regla_id):
        self._cargar()
        with self._lock:
            antes = len(self._config["port_forwards"])
            self._config["port_forwards"] = [
                r for r in self._config["port_forwards"]
                if int(r.get("id", 0)) != int(regla_id)]
            if len(self._config["port_forwards"]) == antes:
                raise ValueError("Reenvío de puertos no encontrado")
            _guardar(self._config)
            return True

    def traducir_entrada(self, ip_destino, puerto_destino, protocolo="tcp",
                         interfaz=None):
        """Aplica la primera regla DNAT coincidente al destino."""
        self._cargar()
        try:
            destino = str(ip_destino).strip()
            ipaddress.IPv4Address(destino)
        except ValueError:
            return None
        try:
            p = int(puerto_destino)
        except (TypeError, ValueError):
            return None
        with self._lock:
            reglas = [r for r in self._config["port_forwards"]
                      if r.get("activo", True)]
        proto = str(protocolo or "tcp").lower()
        for r in reglas:
            if r.get("protocolo") != proto:
                continue
            if interfaz and r.get("interfaz") and r["interfaz"] != interfaz:
                continue
            if int(r.get("puerto_externo", -1)) != p:
                continue
            externa = r.get("ip_externa") or "0.0.0.0"
            if externa not in ("0.0.0.0", "any") and externa != destino:
                continue
            resultado = {
                "regla": r.get("nombre"),
                "ip_original": destino,
                "puerto_original": p,
                "ip_traducida": r.get("ip_interna"),
                "puerto_traducido": int(r.get("puerto_interno")),
                "protocolo": proto,
            }
            with self._lock:
                self._stats["dnat_aplicadas"] += 1
                self._traducciones.appendleft({
                    "direccion": "entrada", "regla": r.get("nombre"),
                    "origen": f"{destino}:{p}",
                    "destino": f"{r.get('ip_interna')}:{r.get('puerto_interno')}",
                    "traducido_a": r.get("ip_interna"),
                    "hora": hora_texto(time.time()),
                })
            return resultado
        return None

    # ------------------------------------------------------------------ nftables
    def _render_nft(self):
        dnat = []
        for r in self._config["port_forwards"]:
            if not r.get("activo", True):
                continue
            try:
                proto = str(r.get("protocolo") or "tcp").lower()
                if proto not in ("tcp", "udp"):
                    continue
                ip_ext = str(r.get("ip_externa") or "0.0.0.0").strip()
                ip_int = str(ipaddress.IPv4Address(str(r.get("ip_interna"))))
                p_ext = int(r.get("puerto_externo"))
                p_int = int(r.get("puerto_interno"))
                if not (1 <= p_ext <= 65535 and 1 <= p_int <= 65535):
                    continue
                if ip_ext not in ("", "0.0.0.0", "any"):
                    ip_ext = str(ipaddress.IPv4Address(ip_ext))
            except (ValueError, TypeError):
                continue
            partes = []
            interfaz = _validar_interfaz(r.get("interfaz"), requerida=False) \
                if r.get("interfaz") else ""
            if interfaz:
                partes.append(f'iifname "{interfaz}"')
            if ip_ext and ip_ext != "0.0.0.0":
                partes.append(f"ip daddr {ip_ext}")
            partes.append(f"{proto} dport {p_ext}")
            partes.append(f"dnat ip to {ip_int}:{p_int}")
            dnat.append(" ".join(partes))
        snat = []
        for r in self._config["snat"]:
            if not r.get("activo", True):
                continue
            try:
                red = ipaddress.IPv4Network(str(r.get("cidr_origen")), strict=False)
                tipo = str(r.get("tipo") or "masquerade").lower()
                ip_salida = ""
                if tipo == "snat":
                    ip_salida = str(ipaddress.IPv4Address(str(r.get("ip_salida"))))
                    if not ip_salida:
                        continue
            except (ValueError, TypeError):
                continue
            partes = [f"ip saddr {red}"]
            interfaz = ""
            if r.get("interfaz"):
                try:
                    interfaz = _validar_interfaz(r.get("interfaz"))
                except ValueError:
                    interfaz = ""
            if interfaz:
                partes.append(f'oifname "{interfaz}"')
            if tipo == "masquerade":
                partes.append("masquerade")
            elif tipo == "snat":
                partes.append(f"snat ip to {ip_salida}")
            else:
                continue
            snat.append(" ".join(partes))
        lineas = []
        if dnat:
            lineas.append("    chain prerouting {")
            lineas.append("        type nat hook prerouting priority dstnat; policy accept;")
            for regla in dnat:
                lineas.append("        " + regla)
            lineas.append("    }")
        if snat:
            lineas.append("    chain postrouting {")
            lineas.append("        type nat hook postrouting priority srcnat; policy accept;")
            for regla in snat:
                lineas.append("        " + regla)
            lineas.append("    }")
        if not lineas:
            return ""
        return f"table inet {TABLA_NFT} {{\n" + "\n".join(lineas) + "\n}\n"

    def _nft_ejecutar(self, args, entrada=None):
        env = dict(os.environ, LC_ALL="C", LANG="C")
        res = subprocess.run(
            [self._nft] + list(args), input=entrada, capture_output=True,
            text=True, timeout=10, env=env, check=False)
        return res.returncode, (res.stdout or "").strip(), (res.stderr or "").strip()

    def _puede_root(self):
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            return False, "Ejecuta Nocturnet con sudo para aplicar NAT en el kernel"
        if not self._nft:
            self._nft = os.environ.get("NOCTURNET_NFT_BIN") or shutil.which("nft") or ""
        if not self._nft or not os.path.isfile(self._nft):
            return False, "nftables (nft) no está instalado"
        return True, ""

    def _borrar_tabla(self):
        rc, _, _ = self._nft_ejecutar(["list", "table", "inet", TABLA_NFT])
        if rc == 0:
            self._nft_ejecutar(["delete", "table", "inet", TABLA_NFT])

    def limpiar_sistema(self):
        self._cargar()
        ok, motivo = self._puede_root()
        with self._lock:
            if not ok:
                self._sync = {
                    "activo": False, "motivo": motivo, "reglas": 0,
                    "ultima": hora_texto(time.time()),
                    "herramienta": "nft",
                }
                return dict(self._sync)
            try:
                self._borrar_tabla()
                self._sync = {
                    "activo": False, "motivo": "Reglas NAT retiradas",
                    "reglas": 0, "ultima": hora_texto(time.time()),
                    "herramienta": "nft",
                }
            except Exception as exc:
                self._sync = {
                    "activo": False, "motivo": f"No se pudieron retirar las reglas: {exc}",
                    "reglas": 0, "ultima": hora_texto(time.time()),
                    "herramienta": "nft",
                }
            return dict(self._sync)

    def sincronizar_sistema(self):
        """Aplica las reglas NAT activas a nftables (requiere root)."""
        self._cargar()
        ok, motivo = self._puede_root()
        if not ok:
            with self._lock:
                self._sync = {
                    "activo": False, "motivo": motivo, "reglas": 0,
                    "ultima": hora_texto(time.time()), "herramienta": "nft",
                }
                return dict(self._sync)
        with self._lock:
            script = self._render_nft()
            cantidad = len([r for r in self._config["port_forwards"]
                            if r.get("activo", True)]) + len(
                [r for r in self._config["snat"] if r.get("activo", True)])
            self._stats["sincronizaciones"] += 1
            try:
                self._borrar_tabla()
                if script:
                    rc, out, err = self._nft_ejecutar(["-f", "-"], entrada=script)
                    if rc != 0:
                        self._stats["errores_sync"] += 1
                        self._sync = {
                            "activo": False,
                            "motivo": "nft rechazó las reglas: " + (
                                (err or out or "error desconocido")[:160]),
                            "reglas": 0, "ultima": hora_texto(time.time()),
                            "herramienta": "nft",
                        }
                        return dict(self._sync)
                self._sync = {
                    "activo": bool(script),
                    "motivo": (f"{cantidad} reglas NAT aplicadas en nftables"
                               if script else "No hay reglas NAT activas"),
                    "reglas": cantidad, "ultima": hora_texto(time.time()),
                    "herramienta": "nft",
                }
            except Exception as exc:
                self._stats["errores_sync"] += 1
                self._sync = {
                    "activo": False, "motivo": f"Error al aplicar NAT: {exc}",
                    "reglas": 0, "ultima": hora_texto(time.time()),
                    "herramienta": "nft",
                }
            return dict(self._sync)

    # ------------------------------------------------------------------ estado
    def iniciar_auto(self):
        self._cargar()
        with self._lock:
            habilitado = self._config["habilitado"]
            reenviador = self._config["reenviador"]
        if habilitado:
            self.sincronizar_sistema()
        if reenviador:
            try:
                from system.ngfw import forward
                forward.iniciar()
            except Exception:
                pass

    def detener_auto(self):
        try:
            from system.ngfw import forward
            forward.detener()
        except Exception:
            pass

    def estado(self):
        self._cargar()
        with self._lock:
            return {
                "config": json.loads(json.dumps(self._config)),
                "snat": [dict(r) for r in self._config["snat"]],
                "port_forwards": [dict(r) for r in self._config["port_forwards"]],
                "sincronizacion": dict(self._sync),
                "traducciones_recientes": list(self._traducciones)[:20],
                "estadisticas": dict(self._stats),
            }


nat = NAT()
