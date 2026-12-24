"""Reglas de filtrado de paquetes, zonas (VLAN) y control de aplicaciones."""

import ipaddress
import json
import re
import threading
from functools import lru_cache

from system import db
from system.ngfw.dpi import APLICACIONES, CATEGORIAS_APPS

CLAVE_REGLAS = "ngfw_reglas"
CLAVE_ZONAS = "ngfw_zonas"
CLAVE_POLITICAS = "ngfw_politicas"
CLAVE_APPS_REGLAS = "ngfw_apps_reglas"
CLAVE_POLITICA_DEFECTO = "ngfw_politica_defecto"

ZONAS_DEFECTO = [
    {
        "nombre": "lan", "descripcion": "Red interna de confianza",
        "cidrs": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
        "vlan": None,
    },
    {
        "nombre": "servidores", "descripcion": "Servidores y servicios internos",
        "cidrs": ["192.168.10.0/24"], "vlan": 10,
    },
    {
        "nombre": "invitados", "descripcion": "Wi-Fi de invitados",
        "cidrs": ["192.168.20.0/24"], "vlan": 20,
    },
    {
        "nombre": "iot", "descripcion": "Dispositivos IoT",
        "cidrs": ["192.168.30.0/24"], "vlan": 30,
    },
    {
        "nombre": "wan", "descripcion": "Internet / WAN",
        "cidrs": ["0.0.0.0/0", "::/0"], "vlan": None,
    },
]

POLITICAS_DEFECTO = {
    "lan|wan": "permitir",
    "lan|servidores": "permitir",
    "lan|lan": "permitir",
    "servidores|lan": "bloquear",
    "servidores|wan": "permitir",
    "servidores|servidores": "permitir",
    "invitados|wan": "permitir",
    "invitados|lan": "bloquear",
    "invitados|servidores": "bloquear",
    "invitados|iot": "bloquear",
    "invitados|invitados": "permitir",
    "iot|wan": "permitir",
    "iot|lan": "bloquear",
    "iot|servidores": "bloquear",
    "iot|invitados": "bloquear",
    "iot|iot": "permitir",
    "wan|lan": "bloquear",
    "wan|servidores": "bloquear",
    "wan|invitados": "bloquear",
    "wan|iot": "bloquear",
    "wan|wan": "bloquear",
}

_RE_NOMBRE_ZONA = re.compile(r"^[a-z0-9][a-z0-9_-]{0,23}$")
_RE_INTERFAZ = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")


def _cargar_json(clave, defecto):
    valor = db.obtener_config(clave)
    if valor is None:
        return json.loads(json.dumps(defecto))
    try:
        dato = json.loads(valor)
    except (TypeError, ValueError):
        return json.loads(json.dumps(defecto))
    if isinstance(defecto, list) and not isinstance(dato, list):
        return json.loads(json.dumps(defecto))
    if isinstance(defecto, dict) and not isinstance(dato, dict):
        return json.loads(json.dumps(defecto))
    return dato


def _guardar_json(clave, valor):
    try:
        db.guardar_config(
            clave, json.dumps(valor, ensure_ascii=False, separators=(",", ":")))
    except Exception:
        pass


def normalizar_cidr(texto):
    """Valida una IP/CIDR o devuelve ``"any"``."""
    valor = str(texto or "any").strip().lower()
    if valor in ("", "any", "cualquiera", "*"):
        return "any"
    try:
        red = ipaddress.ip_network(valor, strict=False)
    except ValueError as exc:
        raise ValueError(f"IP/CIDR inválido: {texto}") from exc
    return str(red)


@lru_cache(maxsize=512)
def _red(cidr):
    return ipaddress.ip_network(cidr, strict=False)


def ip_en_cidr(ip, cidr):
    if cidr in ("any", "", None):
        return True
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    try:
        red = _red(str(cidr))
    except ValueError:
        return False
    if addr.version != red.version:
        if getattr(addr, "ipv4_mapped", None) is not None:
            addr = addr.ipv4_mapped
        else:
            return False
    return addr in red


@lru_cache(maxsize=512)
def _parsear_puertos(especificacion):
    texto = str(especificacion or "any").strip().lower()
    if texto in ("", "any", "*"):
        return None
    rangos = []
    for parte in texto.split(","):
        parte = parte.strip()
        if not parte:
            continue
        if "-" in parte:
            a, b = parte.split("-", 1)
            ini, fin = int(a), int(b)
            if not (0 <= ini <= fin <= 65535):
                raise ValueError(f"Rango de puertos inválido: {parte}")
            rangos.append((ini, fin))
        else:
            p = int(parte)
            if not 0 <= p <= 65535:
                raise ValueError(f"Puerto inválido: {parte}")
            rangos.append((p, p))
    if not rangos:
        return None
    return tuple(sorted(set(rangos)))


def normalizar_puertos(texto):
    """Valida una lista/rango de puertos (``80,443,8000-8100``) o ``any``."""
    valor = str(texto or "any").strip().lower()
    if valor in ("", "any", "cualquiera", "*"):
        return "any"
    try:
        rangos = _parsear_puertos(valor)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Puertos inválidos: {texto}") from exc
    if not rangos:
        return "any"
    partes = []
    for a, b in rangos:
        partes.append(str(a) if a == b else f"{a}-{b}")
    return ",".join(partes)


@lru_cache(maxsize=2048)
def _rangos_puerto(especificacion):
    return _parsear_puertos(str(especificacion or "any"))


def puerto_coincide(especificacion, puerto):
    rangos = _rangos_puerto(str(especificacion or "any"))
    if rangos is None:
        return True
    if puerto is None:
        return False
    try:
        p = int(puerto)
    except (TypeError, ValueError):
        return False
    return any(a <= p <= b for a, b in rangos)


class Reglas:
    def __init__(self):
        self._lock = threading.RLock()
        self._reglas = None
        self._zonas = None
        self._politicas = None
        self._apps = None
        self._politica_defecto = None
        self._contadores = {}
        self._contadores_apps = {}

    # ------------------------------------------------------------------ carga
    def _cargar(self):
        with self._lock:
            if self._reglas is not None:
                return
            self._reglas = _cargar_json(CLAVE_REGLAS, [])
            self._zonas = _cargar_json(CLAVE_ZONAS, ZONAS_DEFECTO)
            self._politicas = _cargar_json(CLAVE_POLITICAS, POLITICAS_DEFECTO)
            self._apps = _cargar_json(CLAVE_APPS_REGLAS, [])
            defecto = db.obtener_config(CLAVE_POLITICA_DEFECTO, "permitir")
            self._politica_defecto = defecto if defecto in ("permitir", "bloquear") else "permitir"

    def _siguiente_id(self, items):
        return max([int(i.get("id", 0)) for i in items] + [0]) + 1

    # ------------------------------------------------------------------ filtrado
    def listar_reglas(self):
        self._cargar()
        with self._lock:
            salida = []
            for regla in self._reglas:
                item = dict(regla)
                item["coincidencias"] = self._contadores.get(regla.get("id"), 0)
                salida.append(item)
            return salida

    def agregar_regla(self, datos):
        self._cargar()
        datos = datos or {}
        nombre = str(datos.get("nombre") or "").strip()
        if not nombre or len(nombre) > 80:
            raise ValueError("El nombre de la regla es obligatorio (máx. 80 caracteres)")
        accion = str(datos.get("accion") or "").strip().lower()
        if accion not in ("permitir", "bloquear"):
            raise ValueError("La acción debe ser 'permitir' o 'bloquear'")
        protocolo = str(datos.get("protocolo") or "any").strip().lower()
        if protocolo not in ("any", "tcp", "udp", "icmp"):
            raise ValueError("Protocolo inválido (tcp, udp, icmp o any)")
        regla = {
            "id": None,
            "nombre": nombre,
            "accion": accion,
            "protocolo": protocolo,
            "ip_origen": normalizar_cidr(datos.get("ip_origen", "any")),
            "puerto_origen": normalizar_puertos(datos.get("puerto_origen", "any")),
            "ip_destino": normalizar_cidr(datos.get("ip_destino", "any")),
            "puerto_destino": normalizar_puertos(datos.get("puerto_destino", "any")),
            "zona_origen": str(datos.get("zona_origen") or "any").strip().lower(),
            "zona_destino": str(datos.get("zona_destino") or "any").strip().lower(),
            "habilitada": bool(datos.get("habilitada", True)),
        }
        with self._lock:
            regla["id"] = self._siguiente_id(self._reglas)
            self._reglas.append(regla)
            _guardar_json(CLAVE_REGLAS, self._reglas)
            return dict(regla)

    def actualizar_regla(self, regla_id, cambios):
        self._cargar()
        cambios = cambios or {}
        with self._lock:
            for regla in self._reglas:
                if int(regla.get("id", 0)) != int(regla_id):
                    continue
                if "nombre" in cambios:
                    nombre = str(cambios["nombre"] or "").strip()
                    if not nombre or len(nombre) > 80:
                        raise ValueError("Nombre de regla inválido")
                    regla["nombre"] = nombre
                if "accion" in cambios:
                    accion = str(cambios["accion"] or "").strip().lower()
                    if accion not in ("permitir", "bloquear"):
                        raise ValueError("Acción inválida")
                    regla["accion"] = accion
                if "protocolo" in cambios:
                    protocolo = str(cambios["protocolo"] or "any").strip().lower()
                    if protocolo not in ("any", "tcp", "udp", "icmp"):
                        raise ValueError("Protocolo inválido")
                    regla["protocolo"] = protocolo
                if "ip_origen" in cambios:
                    regla["ip_origen"] = normalizar_cidr(cambios["ip_origen"])
                if "ip_destino" in cambios:
                    regla["ip_destino"] = normalizar_cidr(cambios["ip_destino"])
                if "puerto_origen" in cambios:
                    regla["puerto_origen"] = normalizar_puertos(cambios["puerto_origen"])
                if "puerto_destino" in cambios:
                    regla["puerto_destino"] = normalizar_puertos(cambios["puerto_destino"])
                if "zona_origen" in cambios:
                    regla["zona_origen"] = str(cambios["zona_origen"] or "any").strip().lower()
                if "zona_destino" in cambios:
                    regla["zona_destino"] = str(cambios["zona_destino"] or "any").strip().lower()
                if "habilitada" in cambios:
                    regla["habilitada"] = bool(cambios["habilitada"])
                _guardar_json(CLAVE_REGLAS, self._reglas)
                item = dict(regla)
                item["coincidencias"] = self._contadores.get(regla.get("id"), 0)
                return item
        raise ValueError("Regla no encontrada")

    def eliminar_regla(self, regla_id):
        self._cargar()
        with self._lock:
            antes = len(self._reglas)
            self._reglas = [r for r in self._reglas
                            if int(r.get("id", 0)) != int(regla_id)]
            if len(self._reglas) == antes:
                raise ValueError("Regla no encontrada")
            self._contadores.pop(int(regla_id), None)
            _guardar_json(CLAVE_REGLAS, self._reglas)
            return True

    def evaluar_reglas(self, flujo, zona_origen="desconocida",
                       zona_destino="desconocida", defecto=None):
        self._cargar()
        if defecto is None:
            defecto = self._politica_defecto
        protocolo = str(flujo.get("protocolo") or "tcp").lower()
        ip_o = flujo.get("ip_origen")
        ip_d = flujo.get("ip_destino")
        po = flujo.get("puerto_origen")
        pd = flujo.get("puerto_destino")
        with self._lock:
            for regla in self._reglas:
                if not regla.get("habilitada", True):
                    continue
                if regla.get("protocolo", "any") not in ("any", protocolo):
                    continue
                zo = regla.get("zona_origen", "any")
                zd = regla.get("zona_destino", "any")
                if zo != "any" and zo != zona_origen:
                    continue
                if zd != "any" and zd != zona_destino:
                    continue
                if not ip_en_cidr(ip_o, regla.get("ip_origen", "any")):
                    continue
                if not ip_en_cidr(ip_d, regla.get("ip_destino", "any")):
                    continue
                if not puerto_coincide(regla.get("puerto_origen", "any"), po):
                    continue
                if not puerto_coincide(regla.get("puerto_destino", "any"), pd):
                    continue
                rid = regla.get("id")
                self._contadores[rid] = self._contadores.get(rid, 0) + 1
                return {
                    "accion": regla["accion"],
                    "regla": regla["nombre"],
                    "regla_id": rid,
                    "explicita": True,
                }
        return {
            "accion": defecto,
            "regla": "Política por defecto",
            "regla_id": None,
            "explicita": False,
        }

    # ------------------------------------------------------------------ zonas
    def listar_zonas(self):
        self._cargar()
        with self._lock:
            return json.loads(json.dumps(self._zonas))

    def _validar_zonas(self, nombre, descripcion, cidrs, vlan):
        nombre = str(nombre or "").strip().lower()
        if not _RE_NOMBRE_ZONA.match(nombre):
            raise ValueError("Nombre de zona inválido (minúsculas, números, _ o -; máx. 24)")
        if not isinstance(cidrs, (list, tuple)) or not cidrs:
            raise ValueError("La zona necesita al menos un CIDR")
        limpios = []
        for c in cidrs:
            normal = normalizar_cidr(c)
            if normal == "any":
                raise ValueError("CIDR inválido: any no es una subred concreta")
            if normal not in limpios:
                limpios.append(normal)
        if vlan in (None, "", "null"):
            vlan_val = None
        else:
            try:
                vlan_val = int(vlan)
            except (TypeError, ValueError) as exc:
                raise ValueError("VLAN inválida") from exc
            if not 1 <= vlan_val <= 4094:
                raise ValueError("La VLAN debe estar entre 1 y 4094")
        return {
            "nombre": nombre,
            "descripcion": str(descripcion or "").strip()[:160],
            "cidrs": limpios,
            "vlan": vlan_val,
        }

    def agregar_zona(self, nombre, descripcion="", cidrs=None, vlan=None):
        self._cargar()
        zona = self._validar_zonas(nombre, descripcion, cidrs, vlan)
        with self._lock:
            if any(z["nombre"] == zona["nombre"] for z in self._zonas):
                raise ValueError("Ya existe una zona con ese nombre")
            self._zonas.append(zona)
            _guardar_json(CLAVE_ZONAS, self._zonas)
            return dict(zona)

    def eliminar_zona(self, nombre):
        self._cargar()
        nombre = str(nombre or "").strip().lower()
        with self._lock:
            if nombre == "wan":
                raise ValueError("La zona wan no se puede eliminar")
            antes = len(self._zonas)
            self._zonas = [z for z in self._zonas if z["nombre"] != nombre]
            if len(self._zonas) == antes:
                raise ValueError("Zona no encontrada")
            for clave in list(self._politicas.keys()):
                if clave.startswith(nombre + "|") or clave.endswith("|" + nombre):
                    self._politicas.pop(clave, None)
            _guardar_json(CLAVE_ZONAS, self._zonas)
            _guardar_json(CLAVE_POLITICAS, self._politicas)
            return True

    def zona_de(self, ip):
        self._cargar()
        if not ip:
            return "desconocida"
        try:
            addr = ipaddress.ip_address(str(ip).strip())
        except ValueError:
            return "desconocida"
        if getattr(addr, "ipv4_mapped", None) is not None:
            addr = addr.ipv4_mapped
        mejor = None
        mejor_bits = -1
        with self._lock:
            for zona in self._zonas:
                for cidr in zona.get("cidrs", []):
                    try:
                        red = ipaddress.ip_network(cidr, strict=False)
                    except ValueError:
                        continue
                    if addr.version != red.version:
                        continue
                    if addr in red and red.prefixlen > mejor_bits:
                        mejor = zona["nombre"]
                        mejor_bits = red.prefixlen
        return mejor or "desconocida"

    def politicas(self):
        self._cargar()
        with self._lock:
            return dict(self._politicas)

    def configurar_politica(self, origen, destino, accion):
        self._cargar()
        origen = str(origen or "").strip().lower()
        destino = str(destino or "").strip().lower()
        accion = str(accion or "").strip().lower()
        if accion not in ("permitir", "bloquear", "heredar"):
            raise ValueError("Acción de política inválida")
        with self._lock:
            nombres = {z["nombre"] for z in self._zonas}
            if origen not in nombres or destino not in nombres:
                raise ValueError("Zona desconocida")
            clave = f"{origen}|{destino}"
            if accion == "heredar":
                self._politicas.pop(clave, None)
            else:
                self._politicas[clave] = accion
            _guardar_json(CLAVE_POLITICAS, self._politicas)
            return {"clave": clave, "accion": self._politicas.get(clave, "heredar")}

    def evaluar_zonas(self, zona_origen, zona_destino):
        self._cargar()
        with self._lock:
            clave = f"{zona_origen}|{zona_destino}"
            if clave in self._politicas:
                accion = self._politicas[clave]
                explicita = True
            elif zona_origen == zona_destino:
                accion = "permitir"
                explicita = False
            else:
                accion = "bloquear"
                explicita = False
            return {
                "accion": accion,
                "permitido": accion == "permitir",
                "explicita": explicita,
                "motivo": f"Política de zonas {zona_origen} → {zona_destino}: {accion}",
            }

    def estado_zonas(self):
        self._cargar()
        with self._lock:
            return {
                "zonas": json.loads(json.dumps(self._zonas)),
                "politicas": dict(self._politicas),
                "politicas_defecto": dict(POLITICAS_DEFECTO),
            }

    # ------------------------------------------------------------------ apps
    def listar_apps_reglas(self):
        self._cargar()
        with self._lock:
            salida = []
            for regla in self._apps:
                item = dict(regla)
                item["coincidencias"] = self._contadores_apps.get(regla.get("id"), 0)
                salida.append(item)
            return salida

    def agregar_app_regla(self, objetivo, accion="bloquear"):
        self._cargar()
        objetivo = str(objetivo or "").strip().lower()
        accion = str(accion or "").strip().lower()
        if accion not in ("permitir", "bloquear"):
            raise ValueError("Acción inválida")
        if objetivo == "*":
            pass
        elif objetivo.startswith("categoria:"):
            cat = objetivo.split(":", 1)[1]
            if cat not in CATEGORIAS_APPS:
                raise ValueError("Categoría de aplicación desconocida")
        elif objetivo not in APLICACIONES:
            raise ValueError("Aplicación desconocida")
        with self._lock:
            if any(r.get("objetivo") == objetivo and r.get("accion") == accion
                   for r in self._apps):
                raise ValueError("Ya existe esa regla de aplicación")
            regla = {
                "id": self._siguiente_id(self._apps),
                "objetivo": objetivo,
                "accion": accion,
            }
            self._apps.append(regla)
            _guardar_json(CLAVE_APPS_REGLAS, self._apps)
            return dict(regla)

    def eliminar_app_regla(self, regla_id):
        self._cargar()
        with self._lock:
            antes = len(self._apps)
            self._apps = [r for r in self._apps
                          if int(r.get("id", 0)) != int(regla_id)]
            if len(self._apps) == antes:
                raise ValueError("Regla de aplicación no encontrada")
            self._contadores_apps.pop(int(regla_id), None)
            _guardar_json(CLAVE_APPS_REGLAS, self._apps)
            return True

    def evaluar_app(self, identificacion):
        if not identificacion:
            return None
        self._cargar()
        app_id = identificacion.get("id")
        categoria = identificacion.get("categoria")
        with self._lock:
            for regla in self._apps:
                objetivo = regla.get("objetivo")
                if (objetivo == "*" or objetivo == app_id
                        or objetivo == f"categoria:{categoria}"):
                    rid = regla.get("id")
                    self._contadores_apps[rid] = self._contadores_apps.get(rid, 0) + 1
                    return {
                        "accion": regla["accion"],
                        "regla": objetivo,
                        "regla_id": rid,
                    }
        return None

    def estado_apps(self):
        return {
            "catalogo": json.loads(json.dumps(APLICACIONES)),
            "categorias": dict(CATEGORIAS_APPS),
            "reglas": self.listar_apps_reglas(),
        }

    # ------------------------------------------------------------------ política
    @property
    def politica_defecto(self):
        self._cargar()
        with self._lock:
            return self._politica_defecto

    def configurar_politica_defecto(self, accion):
        accion = str(accion or "").strip().lower()
        if accion not in ("permitir", "bloquear"):
            raise ValueError("Acción inválida")
        self._cargar()
        with self._lock:
            self._politica_defecto = accion
            try:
                db.guardar_config(CLAVE_POLITICA_DEFECTO, accion)
            except Exception:
                pass
            return accion


reglas = Reglas()
