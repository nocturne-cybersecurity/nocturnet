"""Utilidades compartidas por el motor de detección."""

import ipaddress
import socket
import time

SERVICIOS_CONOCIDOS = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    514: "syslog",
    587: "submission",
    636: "ldaps",
    993: "imaps",
    995: "pop3s",
    1433: "ms-sql",
    1521: "oracle",
    2049: "nfs",
    2375: "docker",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
    9200: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
}

# Rangos que consideramos "locales" (nunca se bloquean automáticamente)
_REDES_LOCALES = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def nombre_servicio(puerto):
    """Devuelve un nombre legible para el puerto TCP indicado."""
    if puerto is None:
        return "desconocido"
    try:
        puerto = int(puerto)
    except (TypeError, ValueError):
        return "desconocido"
    if puerto in SERVICIOS_CONOCIDOS:
        return SERVICIOS_CONOCIDOS[puerto]
    try:
        return socket.getservbyport(puerto, "tcp")
    except OSError:
        return "desconocido"


def ip_valida(ip):
    try:
        ipaddress.ip_address(str(ip).strip())
        return True
    except ValueError:
        return False


def es_ip_local(ip):
    """True para loopback, redes privadas RFC1918 y link-local.

    Los rangos de documentación (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
    se consideran externos, igual que cualquier IP pública.
    """
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return True
    if addr.is_loopback or addr.is_unspecified:
        return True
    return any(addr in red for red in _REDES_LOCALES if addr.version == red.version)


def limpiar_texto(texto, maximo=200):
    """Deja texto imprimible en una sola línea para mostrarlo en el panel."""
    if texto is None:
        return ""
    if isinstance(texto, (bytes, bytearray)):
        texto = texto.decode("latin-1", "replace")
    texto = "".join(c if 32 <= ord(c) < 127 or c in "\t" else " " for c in str(texto))
    texto = " ".join(texto.split())
    if len(texto) > maximo:
        texto = texto[: maximo - 1] + "…"
    return texto


def hora_texto(ts):
    return time.strftime("%H:%M:%S", time.localtime(ts))
