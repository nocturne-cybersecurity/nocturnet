"""Inspección profunda de paquetes (DPI), aplicaciones L7 y dominios.

Incluye:
- Firmas de malware, exploits y fuga de datos sobre el payload real.
- Identificación de aplicaciones (BitTorrent, VPN, SSH, HTTP/TLS, etc.) y de
  categorías de dominios (redes sociales, torrent, apuestas...).
- Extracción de dominios desde DNS, cabecera Host HTTP y SNI de TLS.
"""

import re
from urllib.parse import urlsplit

from system.util import limpiar_texto

# ---------------------------------------------------------------------------
# Catálogo de aplicaciones (control de aplicaciones de capa 7)
# ---------------------------------------------------------------------------
APLICACIONES = {
    "bittorrent": {
        "nombre": "BitTorrent",
        "categoria": "p2p",
        "descripcion": "Protocolo P2P BitTorrent (trackers, DHT o clientes).",
    },
    "p2p": {
        "nombre": "P2P genérico",
        "categoria": "p2p",
        "descripcion": "Tráfico peer-to-peer (eDonkey, Gnutella...).",
    },
    "redes_sociales": {
        "nombre": "Redes sociales",
        "categoria": "redes_sociales",
        "descripcion": "Acceso a plataformas sociales por dominio, SNI o Host.",
    },
    "openvpn": {
        "nombre": "OpenVPN",
        "categoria": "vpn",
        "descripcion": "Cliente o servidor OpenVPN en cualquier puerto.",
    },
    "wireguard": {
        "nombre": "WireGuard",
        "categoria": "vpn",
        "descripcion": "Túnel WireGuard (handshake de 148/92 bytes o UDP 51820).",
    },
    "ipsec": {
        "nombre": "IPsec / IKE",
        "categoria": "vpn",
        "descripcion": "Negociación IKE/IPsec (UDP 500/4500 con cabecera IKE).",
    },
    "ssh": {
        "nombre": "SSH",
        "categoria": "remoto",
        "descripcion": "Banner o sesión SSH.",
    },
    "http": {
        "nombre": "HTTP",
        "categoria": "web",
        "descripcion": "Tráfico HTTP en claro.",
    },
    "tls": {
        "nombre": "TLS/HTTPS",
        "categoria": "web",
        "descripcion": "Tráfico cifrado TLS.",
    },
    "dns": {
        "nombre": "DNS",
        "categoria": "dns",
        "descripcion": "Consultas DNS.",
    },
    "correo": {
        "nombre": "Correo (SMTP/IMAP/POP)",
        "categoria": "correo",
        "descripcion": "Protocolos de correo electrónico.",
    },
    "ftp": {
        "nombre": "FTP",
        "categoria": "transferencia",
        "descripcion": "Protocolo FTP.",
    },
    "telnet": {
        "nombre": "Telnet",
        "categoria": "remoto",
        "descripcion": "Protocolo Telnet sin cifrar.",
    },
}

CATEGORIAS_APPS = {
    "p2p": "P2P / Torrents",
    "redes_sociales": "Redes sociales",
    "vpn": "Clientes VPN",
    "remoto": "Acceso remoto",
    "web": "Navegación web",
    "dns": "DNS",
    "correo": "Correo",
    "transferencia": "Transferencia de archivos",
}

_DOMINIOS_SOCIALES = (
    "facebook.com", "instagram.com", "twitter.com", "x.com", "tiktok.com",
    "snapchat.com", "reddit.com", "linkedin.com", "youtube.com", "tumblr.com",
    "pinterest.com", "whatsapp.com", "telegram.org", "threads.net",
)
_DOMINIOS_TORRENT = (
    "thepiratebay.org", "1337x.to", "yts.mx", "rarbg.to", "rutracker.org",
    "torrentz.eu", "kickass.to", "limetorrents.info",
)

_RE_HTTP = re.compile(rb"^(?:GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|CONNECT) [^\r\n]+ HTTP/1\.[01]\r?\n")
_RE_HTTP_RESP = re.compile(rb"^HTTP/1\.[01] \d{3}")
_RE_UA_TORRENT = re.compile(
    rb"(?:utorrent|bittorrent|transmission|deluge|qbittorrent|vuze|aria2)", re.I)
_RE_UA_OPENVPN = re.compile(rb"openvpn", re.I)
_RE_UA_TELNET = re.compile(rb"telnet", re.I)
_RE_HOST_HTTP = re.compile(rb"(?im)^host:\s*([^\r\n:]+)")
_RE_HTTP_TARGET = re.compile(rb"^(?:GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH)\s+https?://([^/:\s]+)", re.I)

_RE_DOMINIO = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalizar_dominio(texto):
    """Normaliza un dominio o URL a un nombre de dominio en minúsculas."""
    valor = str(texto or "").strip().lower().strip(".")
    if not valor:
        return ""
    if "://" in valor:
        try:
            valor = urlsplit(valor).hostname or ""
        except ValueError:
            return ""
    valor = valor.split("/")[0].split("?")[0].split("#")[0]
    if valor.startswith("[") and "]" in valor:
        valor = valor[1:valor.index("]")]
    elif valor.count(":") == 1:
        valor = valor.split(":", 1)[0]
    valor = valor.strip().rstrip(".")
    if not valor or len(valor) > 253:
        return ""
    try:
        valor = valor.encode("idna").decode("ascii")
    except UnicodeError:
        return ""
    if not _RE_DOMINIO.match(valor):
        return ""
    return valor


def dominio_en_lista(dominio, lista):
    dom = normalizar_dominio(dominio)
    if not dom:
        return None
    for entrada in lista or ():
        item = str(entrada or "").strip().lower().rstrip(".")
        if not item:
            continue
        if item.startswith("*."):
            item = item[2:]
        item = normalizar_dominio(item)
        if not item:
            continue
        if dom == item or dom.endswith("." + item):
            return item
    return None


def extraer_dominio_dns(payload):
    """Devuelve el QNAME de una consulta DNS o ``""`` si no es válida."""
    datos = bytes(payload or b"")
    if len(datos) < 17:
        return ""
    qdcount = int.from_bytes(datos[4:6], "big")
    if qdcount < 1:
        return ""
    etiquetas = []
    i = 12
    total = 0
    while i < len(datos):
        largo = datos[i]
        i += 1
        if largo == 0:
            break
        if largo & 0xC0:
            return ""
        if largo > 63 or i + largo > len(datos):
            return ""
        total += largo + 1
        if total > 253:
            return ""
        try:
            etiquetas.append(datos[i:i + largo].decode("ascii"))
        except UnicodeDecodeError:
            return ""
        i += largo
    else:
        return ""
    if not etiquetas:
        return ""
    return normalizar_dominio(".".join(etiquetas))


def extraer_host_http(payload):
    datos = bytes(payload or b"")[:4096]
    m = _RE_HOST_HTTP.search(datos)
    if m:
        return normalizar_dominio(m.group(1).decode("latin-1", "ignore"))
    m = _RE_HTTP_TARGET.match(datos)
    if m:
        return normalizar_dominio(m.group(1).decode("latin-1", "ignore"))
    return ""


def extraer_sni_tls(payload):
    """Extrae el SNI del ClientHello TLS de forma acotada y segura."""
    datos = bytes(payload or b"")
    try:
        if len(datos) < 5 + 4 + 34:
            return ""
        if datos[0] != 0x16:  # handshake
            return ""
        if datos[1] != 0x03:
            return ""
        largo_registro = int.from_bytes(datos[3:5], "big")
        fin = min(len(datos), 5 + largo_registro)
        cuerpo = datos[5:fin]
        if len(cuerpo) < 4 or cuerpo[0] != 0x01:
            return ""
        largo_hs = int.from_bytes(cuerpo[1:4], "big")
        hs = cuerpo[4:4 + min(largo_hs, len(cuerpo) - 4)]
        if len(hs) < 38:
            return ""
        pos = 2 + 32
        session_len = hs[pos]
        pos += 1 + session_len
        if pos + 2 > len(hs):
            return ""
        ciphers_len = int.from_bytes(hs[pos:pos + 2], "big")
        pos += 2 + ciphers_len
        if pos >= len(hs):
            return ""
        comp_len = hs[pos]
        pos += 1 + comp_len
        if pos + 2 > len(hs):
            return ""
        ext_len = int.from_bytes(hs[pos:pos + 2], "big")
        pos += 2
        fin_ext = min(len(hs), pos + ext_len)
        while pos + 4 <= fin_ext:
            tipo = int.from_bytes(hs[pos:pos + 2], "big")
            largo = int.from_bytes(hs[pos + 2:pos + 4], "big")
            pos += 4
            if pos + largo > fin_ext:
                return ""
            if tipo == 0:  # server_name
                bloque = hs[pos:pos + largo]
                if len(bloque) >= 5:
                    lista_len = int.from_bytes(bloque[0:2], "big")
                    j = 2
                    fin_lista = min(len(bloque), 2 + lista_len)
                    while j + 3 <= fin_lista:
                        nombre_tipo = bloque[j]
                        nombre_len = int.from_bytes(bloque[j + 1:j + 3], "big")
                        j += 3
                        if j + nombre_len > fin_lista:
                            break
                        if nombre_tipo == 0:
                            return normalizar_dominio(
                                bloque[j:j + nombre_len].decode("ascii", "ignore"))
                        j += nombre_len
                return ""
            pos += largo
    except (IndexError, ValueError):
        return ""
    return ""


def extraer_dominio(payload, protocolo="tcp", puerto=None):
    """Intenta obtener un dominio del payload según el protocolo/puerto."""
    datos = bytes(payload or b"") if not isinstance(payload, str) else payload.encode("latin-1", "ignore")
    if not datos:
        return ""
    dom = extraer_sni_tls(datos)
    if dom:
        return dom
    dom = extraer_host_http(datos)
    if dom:
        return dom
    if puerto == 53 or protocolo == "udp":
        dom = extraer_dominio_dns(datos)
        if dom:
            return dom
    return ""


# ---------------------------------------------------------------------------
# Firmas DPI (malware, exploits y fuga de datos)
# ---------------------------------------------------------------------------
def _rx(patron):
    return re.compile(patron, re.IGNORECASE | re.DOTALL)


FIRMAS_DPI = (
    {
        "id": "eicar", "nombre": "Archivo de prueba EICAR (malware)",
        "categoria": "malware", "severidad": "critica", "ips_extra": True,
        "descripcion": "Firma del archivo de prueba antivirus EICAR.",
        "regex": _rx(re.escape(
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")),
    },
    {
        "id": "log4shell", "nombre": "Exploit Log4Shell (JNDI)",
        "categoria": "exploit", "severidad": "critica", "ips_extra": True,
        "descripcion": "Inyección JNDI contra Log4j (CVE-2021-44228).",
        "regex": _rx(rb"\$\{jndi:(?:ldap|rmi|dns|iiop|http):"),
    },
    {
        "id": "shellshock", "nombre": "Exploit Shellshock",
        "categoria": "exploit", "severidad": "critica", "ips_extra": True,
        "descripcion": "Definición de función maliciosa en cabecera CGI (CVE-2014-6271).",
        "regex": _rx(rb"\(\)\s*\{\s*:;\s*\}\s*;"),
    },
    {
        "id": "sql_injection", "nombre": "Inyección SQL",
        "categoria": "exploit", "severidad": "critica", "ips_extra": False,
        "descripcion": "Patrones de inyección SQL en el payload.",
        "regex": _rx(
            rb"(?:\bunion\s+(?:all\s+)?select\b"
            rb"|(?:'|%27)\s*(?:or|and)\s+(?:'|\")?\w+(?:'|\")?\s*=\s*(?:'|\")?\w+"
            rb"|\bor\s+1\s*=\s*1\b|\bsleep\s*\(\s*\d+\s*\)"
            rb"|\bbenchmark\s*\(|\binformation_schema\b|\bdrop\s+table\b"
            rb"|\bxp_cmdshell\b|\bwaitfor\s+delay\b)"),
    },
    {
        "id": "xss", "nombre": "Cross-Site Scripting (XSS)",
        "categoria": "exploit", "severidad": "alta", "ips_extra": False,
        "descripcion": "Etiquetas o atributos usados para inyectar scripts.",
        "regex": _rx(rb"(?:<script\b|onerror\s*=|onload\s*=|javascript:|<svg[^>]*onload|<iframe\b)"),
    },
    {
        "id": "traversal", "nombre": "Path traversal",
        "categoria": "exploit", "severidad": "alta", "ips_extra": False,
        "descripcion": "Intento de salir del directorio web o leer archivos del sistema.",
        "regex": _rx(rb"(?:\.\./\.\.|/etc/passwd|/etc/shadow|win\.ini|boot\.ini|\.\.\\)"),
    },
    {
        "id": "command_injection", "nombre": "Inyección de comandos",
        "categoria": "exploit", "severidad": "critica", "ips_extra": False,
        "descripcion": "Ejecución encadenada de comandos del sistema.",
        "regex": _rx(
            rb"(?:;\s*(?:cat|ls|id|whoami|uname|wget|curl|bash|sh|nc|python|perl|rm|echo|sleep|ping)\b"
            rb"|\$\((?:cat|ls|id|whoami|uname|wget|curl|bash|sh|nc|python|perl|rm|echo|sleep)\b[^)]*\)"
            rb"|\|\s*(?:bash|sh|nc|netcat)\b)"),
    },
    {
        "id": "reverse_shell", "nombre": "Reverse shell / ejecución remota",
        "categoria": "malware", "severidad": "critica", "ips_extra": True,
        "descripcion": "Comandos típicos de shell inversa o ejecución de payloads.",
        "regex": _rx(
            rb"(?:/bin/(?:ba)?sh\s+-i\b|bash\s+-i\s+>&|nc\s+-e\b|ncat\s+-e\b|"
            rb"rm\s+-rf\s+/|mkfifo\s+/tmp/[^\s]+|chmod\s+\+x\s+/tmp/)"),
    },
    {
        "id": "powershell_encoded", "nombre": "PowerShell codificado",
        "categoria": "malware", "severidad": "alta", "ips_extra": True,
        "descripcion": "Ejecución de PowerShell con comando codificado en Base64.",
        "regex": _rx(rb"powershell(?:\.exe)?\s+[^\r\n]{0,80}-(?:enc|encodedcommand)\b"),
    },
    {
        "id": "private_key", "nombre": "Fuga de clave privada",
        "categoria": "exfiltracion", "severidad": "critica", "ips_extra": True,
        "descripcion": "Cabecera PEM de clave privada expuesta en el tráfico.",
        "regex": _rx(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"),
    },
    {
        "id": "aws_key", "nombre": "Fuga de credenciales AWS",
        "categoria": "exfiltracion", "severidad": "alta", "ips_extra": True,
        "descripcion": "Access Key ID de Amazon Web Services en el payload.",
        "regex": _rx(rb"\bAKIA[0-9A-Z]{16}\b"),
    },
)

_RE_TARJETA = re.compile(rb"\b(?:\d[ -]?){13,19}\b")


def _luhn(valor):
    digitos = [int(c) for c in valor if c.isdigit()]
    if not 13 <= len(digitos) <= 19:
        return False
    suma = 0
    par = False
    for d in reversed(digitos):
        if par:
            d *= 2
            if d > 9:
                d -= 9
        suma += d
        par = not par
    return suma % 10 == 0


SIGNATURAS_DPI = [
    {
        "id": s["id"], "nombre": s["nombre"], "categoria": s["categoria"],
        "severidad": s["severidad"], "descripcion": s["descripcion"],
        "ips_extra": s["ips_extra"],
    }
    for s in FIRMAS_DPI
] + [{
    "id": "credit_card", "nombre": "Posible fuga de tarjeta bancaria",
    "categoria": "exfiltracion", "severidad": "media",
    "descripcion": "Secuencia de 13-19 dígitos que supera la validación de Luhn.",
    "ips_extra": True,
}]


def analizar_payload(payload):
    """Analiza el payload y devuelve la lista de hallazgos DPI."""
    if payload is None:
        return []
    if isinstance(payload, str):
        datos = payload.encode("latin-1", "ignore")
    else:
        datos = bytes(payload)
    if not datos:
        return []
    datos = datos[:65536]
    hallazgos = []
    vistos = set()
    for firma in FIRMAS_DPI:
        try:
            m = firma["regex"].search(datos)
        except Exception:
            m = None
        if not m:
            continue
        inicio = max(0, m.start() - 20)
        fin = min(len(datos), m.end() + 20)
        evidencia = limpiar_texto(datos[inicio:fin], 160)
        hallazgos.append({
            "id": firma["id"],
            "nombre": firma["nombre"],
            "categoria": firma["categoria"],
            "severidad": firma["severidad"],
            "descripcion": firma["descripcion"],
            "evidencia": evidencia,
            "ips_extra": firma["ips_extra"],
        })
        vistos.add(firma["id"])
    if "credit_card" not in vistos:
        for m in _RE_TARJETA.finditer(datos[:4096]):
            candidato = m.group(0)
            if _luhn(candidato):
                hallazgos.append({
                    "id": "credit_card",
                    "nombre": "Posible fuga de tarjeta bancaria",
                    "categoria": "exfiltracion",
                    "severidad": "media",
                    "descripcion": "Secuencia de 13-19 dígitos que supera la validación de Luhn.",
                    "evidencia": limpiar_texto(candidato, 160),
                    "ips_extra": True,
                })
                break
    return hallazgos


def identificar_aplicacion(payload=b"", puerto=None, protocolo="tcp",
                           dominio=""):
    """Identifica la aplicación L7 a partir del payload, dominio y puerto."""
    if isinstance(payload, str):
        datos = payload.encode("latin-1", "ignore")
    else:
        datos = bytes(payload or b"")
    dominio_norm = normalizar_dominio(dominio) if dominio else ""
    if not dominio_norm:
        dominio_norm = extraer_dominio(datos, protocolo, puerto)
    proto = str(protocolo or "tcp").lower()
    try:
        puerto = int(puerto) if puerto is not None else None
    except (TypeError, ValueError):
        puerto = None

    def _res(app_id, confianza="alta", evidencia=""):
        info = APLICACIONES[app_id]
        return {
            "id": app_id,
            "nombre": info["nombre"],
            "categoria": info["categoria"],
            "confianza": confianza,
            "evidencia": evidencia,
        }

    if dominio_en_lista(dominio_norm, _DOMINIOS_SOCIALES):
        return _res("redes_sociales", "alta", dominio_norm)
    if dominio_en_lista(dominio_norm, _DOMINIOS_TORRENT):
        return _res("bittorrent", "alta", dominio_norm)

    if b"\x13BitTorrent protocol" in datos or b"info_hash=" in datos \
            or _RE_UA_TORRENT.search(datos):
        return _res("bittorrent", "alta", "firma BitTorrent")
    if re.search(rb"(?:ed2k://|eDonkey|gnutella|magnet:\?)", datos, re.I):
        return _res("p2p", "media", "firma P2P")
    if _RE_UA_OPENVPN.search(datos):
        return _res("openvpn", "alta", "User-Agent OpenVPN")
    if datos and (datos[0] == 0x38 or (len(datos) > 2 and datos[2] == 0x38)):
        return _res("openvpn", "media", "opcode OpenVPN")
    if proto == "udp":
        if len(datos) in (148, 92) and datos[0] in (1, 2) and datos[1:4] == b"\x00\x00\x00":
            return _res("wireguard", "alta", "handshake WireGuard")
        if puerto == 51820:
            return _res("wireguard", "baja", "UDP 51820")
        if puerto in (500, 4500) and len(datos) >= 28:
            version = datos[17]
            if (version >> 4) == 2:
                return _res("ipsec", "alta", "cabecera IKE")
    if datos.startswith(b"SSH-"):
        return _res("ssh", "alta", "banner SSH")
    if _RE_HTTP.match(datos) or _RE_HTTP_RESP.match(datos):
        return _res("http", "alta", "petición/respuesta HTTP")
    if len(datos) >= 5 and datos[0] in (0x16, 0x17) and datos[1] == 0x03:
        return _res("tls", "alta", "registro TLS")
    if _RE_UA_TELNET.search(datos) or (puerto == 23 and len(datos) >= 3 and b"\xff" in datos[:3]):
        return _res("telnet", "media", "banner Telnet")
    if puerto == 53 or (dominio_norm and extraer_dominio_dns(datos)):
        return _res("dns", "alta", "consulta DNS")
    if datos.startswith(b"220 ") and (b"smtp" in datos.lower() or b"esmtp" in datos.lower()):
        return _res("correo", "alta", "banner SMTP")
    if datos.startswith(b"220 ") and b"ftp" in datos.lower():
        return _res("ftp", "alta", "banner FTP")
    if puerto in (25, 465, 587, 110, 143, 993, 995):
        return _res("correo", "baja", f"puerto {puerto}")
    if puerto == 21:
        return _res("ftp", "baja", "puerto 21")
    return None
