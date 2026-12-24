"""Análisis de cabeceras de red (Ethernet, IPv4, IPv6, TCP, UDP e ICMP).

Utiliza únicamente la biblioteca estándar. Las funciones devuelven diccionarios
normalizados para que el motor NGFW pueda aplicar reglas sin depender del
formato original del paquete.
"""

import ipaddress
import socket
import struct

PROTOCOLOS_IP = {
    1: "icmp",
    6: "tcp",
    17: "udp",
    58: "icmpv6",
}

FLAG_BITS = (
    ("fin", 0x01),
    ("syn", 0x02),
    ("rst", 0x04),
    ("psh", 0x08),
    ("ack", 0x10),
    ("urg", 0x20),
)


def _ip_texto(datos, offset, version):
    if version == 4:
        return socket.inet_ntoa(datos[offset:offset + 4])
    return socket.inet_ntop(socket.AF_INET6, datos[offset:offset + 16])


def parsear_tcp(datos):
    if len(datos) < 20:
        return None
    puerto_origen, puerto_destino, seq, ack = struct.unpack("!HHII", datos[:12])
    offset_datos = (datos[12] >> 4) * 4
    if offset_datos < 20 or offset_datos > len(datos):
        offset_datos = 20
    bits = datos[13]
    flags = {nombre: bool(bits & bit) for nombre, bit in FLAG_BITS}
    return {
        "puerto_origen": puerto_origen,
        "puerto_destino": puerto_destino,
        "seq": seq,
        "ack": ack,
        "flags": flags,
        "flags_texto": ",".join(n for n, v in flags.items() if v),
        "payload": datos[offset_datos:],
    }


def parsear_udp(datos):
    if len(datos) < 8:
        return None
    puerto_origen, puerto_destino, longitud = struct.unpack("!HHH", datos[:6])
    fin = min(len(datos), longitud) if 8 <= longitud <= len(datos) else len(datos)
    return {
        "puerto_origen": puerto_origen,
        "puerto_destino": puerto_destino,
        "longitud": longitud,
        "payload": datos[8:fin],
    }


def parsear_icmp(datos):
    if len(datos) < 4:
        return None
    tipo, codigo = datos[0], datos[1]
    return {
        "puerto_origen": None,
        "puerto_destino": None,
        "tipo": tipo,
        "codigo": codigo,
        "payload": datos[4:],
    }


def _parsear_ipv4(datos):
    if len(datos) < 20 or (datos[0] >> 4) != 4:
        return None
    ihl = (datos[0] & 0x0F) * 4
    if ihl < 20 or ihl > len(datos):
        return None
    longitud_total = struct.unpack("!H", datos[2:4])[0]
    fragmento = struct.unpack("!H", datos[6:8])[0]
    desplazamiento = (fragmento & 0x1FFF) * 8
    mas_fragmentos = bool(fragmento & 0x2000)
    protocolo_num = datos[9]
    ip_origen = _ip_texto(datos, 12, 4)
    ip_destino = _ip_texto(datos, 16, 4)
    fin = min(len(datos), longitud_total) if longitud_total >= ihl else len(datos)
    cuerpo = datos[ihl:fin]
    protocolo = PROTOCOLOS_IP.get(protocolo_num, f"ip-{protocolo_num}")
    base = {
        "version": 4,
        "protocolo_num": protocolo_num,
        "protocolo": protocolo,
        "ip_origen": ip_origen,
        "ip_destino": ip_destino,
        "ttl": datos[8],
        "longitud": fin,
        "fragmentado": bool(mas_fragmentos or desplazamiento),
        "fragmento_offset": desplazamiento,
        "puerto_origen": None,
        "puerto_destino": None,
        "flags": {},
        "flags_texto": "",
        "payload": b"",
    }
    if desplazamiento:
        # Fragmentos posteriores no llevan cabecera de transporte completa.
        base["payload"] = cuerpo
        return base
    transporte = None
    if protocolo_num == 6:
        transporte = parsear_tcp(cuerpo)
    elif protocolo_num == 17:
        transporte = parsear_udp(cuerpo)
    elif protocolo_num == 1:
        transporte = parsear_icmp(cuerpo)
    if transporte:
        base.update(transporte)
    else:
        base["payload"] = cuerpo
    return base


def _parsear_ipv6(datos):
    if len(datos) < 40 or (datos[0] >> 4) != 6:
        return None
    longitud_payload, siguiente, limite = struct.unpack("!HBB", datos[4:8])
    ip_origen = _ip_texto(datos, 8, 6)
    ip_destino = _ip_texto(datos, 24, 6)
    fin = min(len(datos), 40 + longitud_payload) if longitud_payload else len(datos)
    cuerpo = datos[40:fin]
    protocolo = PROTOCOLOS_IP.get(siguiente, f"ipv6-{siguiente}")
    base = {
        "version": 6,
        "protocolo_num": siguiente,
        "protocolo": protocolo,
        "ip_origen": ip_origen,
        "ip_destino": ip_destino,
        "ttl": limite,
        "longitud": fin,
        "fragmentado": False,
        "fragmento_offset": 0,
        "puerto_origen": None,
        "puerto_destino": None,
        "flags": {},
        "flags_texto": "",
        "payload": cuerpo,
    }
    transporte = None
    # Extensiones básicas: Hop-by-Hop (0), Routing (43), Destination (60)
    while siguiente in (0, 43, 60) and len(cuerpo) >= 8:
        siguiente = cuerpo[0]
        largo = (cuerpo[1] + 1) * 8
        cuerpo = cuerpo[largo:]
    base["protocolo_num"] = siguiente
    base["protocolo"] = PROTOCOLOS_IP.get(siguiente, f"ipv6-{siguiente}")
    if siguiente == 6:
        transporte = parsear_tcp(cuerpo)
    elif siguiente == 17:
        transporte = parsear_udp(cuerpo)
    elif siguiente == 58:
        transporte = parsear_icmp(cuerpo)
    if transporte:
        base.update(transporte)
    else:
        base["payload"] = cuerpo
    return base


def parsear_paquete(datos, capa_enlace=None):
    """Parsea un paquete Ethernet/IPv4/IPv6 y devuelve sus cabeceras.

    ``capa_enlace`` puede ser ``"ethernet"`` para forzar el análisis de una
    trama con cabecera Ethernet; si se omite se detecta automáticamente.
    Devuelve ``None`` si los datos no son un paquete IP válido.
    """
    if not isinstance(datos, (bytes, bytearray)) or not datos:
        return None
    datos = bytes(datos)
    es_ethernet = capa_enlace == "ethernet"
    if capa_enlace is None and len(datos) >= 14:
        ethertype = struct.unpack("!H", datos[12:14])[0]
        if (datos[0] >> 4) not in (4, 6):
            es_ethernet = ethertype in (0x0800, 0x86DD)
    if es_ethernet:
        if len(datos) < 14:
            return None
        ethertype = struct.unpack("!H", datos[12:14])[0]
        if ethertype not in (0x0800, 0x86DD):
            return None
        datos = datos[14:]
    version = datos[0] >> 4 if datos else 0
    if version == 4:
        return _parsear_ipv4(datos)
    if version == 6:
        return _parsear_ipv6(datos)
    return None


def parsear_flags(texto):
    """Convierte ``"syn,ack"`` o un dict en un dict de flags booleanos."""
    flags = {nombre: False for nombre, _ in FLAG_BITS}
    if isinstance(texto, dict):
        for nombre in flags:
            flags[nombre] = bool(texto.get(nombre))
        return flags
    limpio = str(texto or "").lower()
    for nombre in flags:
        if nombre in limpio:
            flags[nombre] = True
    return flags


def es_ip(texto):
    try:
        ipaddress.ip_address(str(texto).strip())
        return True
    except ValueError:
        return False


def construir_consulta_dns(nombre, identificador=0x1234):
    """Construye una consulta DNS A simple (útil para pruebas)."""
    etiquetas = []
    for parte in str(nombre).strip(".").split("."):
        datos = parte.encode("idna")[:63]
        etiquetas.append(bytes([len(datos)]) + datos)
    pregunta = b"".join(etiquetas) + b"\x00" + struct.pack("!HH", 1, 1)
    cabecera = struct.pack("!HHHHHH", identificador, 0x0100, 1, 0, 0, 0)
    return cabecera + pregunta
