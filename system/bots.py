"""Firmas y clasificación de bots y clientes automatizados."""

import re

# Herramientas de reconocimiento/ataque automatizado (se consideran agresivas)
HERRAMIENTAS_AGRESIVAS = (
    "masscan", "zmap", "zgrab", "sqlmap", "nikto", "nuclei", "shodan",
    "censys", "nmap", "dirbuster", "gobuster", "wpscan", "hydra", "acunetix",
    "nessus", "openvas", "havij", "whatweb",
)

# Patrones de user-agent de bots/crawlers conocidos y herramientas de ataque.
# Los clientes habituales (curl, wget, requests, navegadores) NO se marcan
# como bots para evitar falsos positivos.
_PATRONES_UA = (
    (r"googlebot", "Googlebot", False),
    (r"bingbot", "Bingbot", False),
    (r"yandexbot", "YandexBot", False),
    (r"duckduckbot", "DuckDuckBot", False),
    (r"baiduspider", "Baiduspider", False),
    (r"applebot", "Applebot", False),
    (r"facebookexternalhit", "Facebook Crawler", False),
    (r"slackbot", "Slackbot", False),
    (r"discordbot", "Discordbot", False),
    (r"telegrambot", "TelegramBot", False),
    (r"whatsapp", "WhatsApp Link Preview", False),
    (r"bingpreview", "BingPreview", False),
    (r"scrapy", "Scrapy", False),
    (r"masscan", "Masscan", True),
    (r"zmap", "ZMap", True),
    (r"zgrab", "ZGrab", True),
    (r"sqlmap", "sqlmap", True),
    (r"nikto", "Nikto", True),
    (r"nuclei", "Nuclei", True),
    (r"shodan", "Shodan", True),
    (r"censys", "Censys", True),
    (r"nmap", "Nmap", True),
    (r"dirbuster", "DirBuster", True),
    (r"gobuster", "Gobuster", True),
    (r"wpscan", "WPScan", True),
    (r"hydra", "Hydra", True),
    (r"acunetix", "Acunetix", True),
    (r"nessus", "Nessus", True),
    (r"openvas", "OpenVAS", True),
    (r"whatweb", "WhatWeb", True),
    (r"generic\s*bot", "Bot genérico", False),
    (r"\bcrawler\b|\bspider\b|\bbot\b", "Bot / Crawler", False),
)

_RE_UA = re.compile(r"user-agent:\s*([^\r\n]+)", re.IGNORECASE)
_RE_PRIMERA = re.compile(r"^([A-Z]+)\s+(\S+)")


def extraer_user_agent(texto):
    m = _RE_UA.search(texto or "")
    if m:
        return m.group(1).strip()[:160]
    return ""


def analizar_bot(texto):
    """Analiza el payload recibido y devuelve info del bot o None.

    Solo clasifica como bot si el User-Agent corresponde a un crawler conocido
    o a una herramienta de reconocimiento/ataque. No se marcan como bot las
    peticiones HTTP sin User-Agent ni las rutas sospechosas (esas las cubre el
    detector de hacking).
    """
    if not texto:
        return None
    bajo = texto.lower()
    nombre = None
    agresivo = False
    for patron, etiqueta, es_agresivo in _PATRONES_UA:
        if re.search(patron, bajo):
            nombre = etiqueta
            agresivo = es_agresivo
            break
    if not nombre:
        return None
    ua = extraer_user_agent(texto)
    ruta = ""
    m = _RE_PRIMERA.search(texto)
    if m:
        ruta = f"{m.group(1)} {m.group(2)}"[:120]
    return {
        "nombre": nombre,
        "user_agent": ua or nombre,
        "ruta": ruta,
        "agresivo": agresivo,
    }
