"""Filtrado web y DNS: dominios maliciosos, phishing y categorías no deseadas."""

import json
import threading

from system import db
from system.ngfw.dpi import dominio_en_lista, normalizar_dominio

CLAVE_WEBFILTER = "ngfw_webfilter"

CATEGORIAS_WEB = {
    "malware": {
        "titulo": "Malware y C2",
        "descripcion": "Dominios de distribución de malware o pruebas EICAR.",
        "dominios": [
            "malware.test", "malware.wicar.org", "malware-domains.com",
            "malware.example",
        ],
        "activa": True,
    },
    "phishing": {
        "titulo": "Phishing",
        "descripcion": "Sitios de suplantación de identidad y robo de credenciales.",
        "dominios": [
            "phishing.test", "phishing.example", "login-seguro.example",
            "paypal-verificacion.example", "banco-alerta.example",
        ],
        "activa": True,
    },
    "redes_sociales": {
        "titulo": "Redes sociales",
        "descripcion": "Plataformas sociales y de mensajería.",
        "dominios": [
            "facebook.com", "instagram.com", "twitter.com", "x.com",
            "tiktok.com", "snapchat.com", "reddit.com", "linkedin.com",
            "youtube.com", "pinterest.com", "threads.net",
        ],
        "activa": False,
    },
    "apuestas": {
        "titulo": "Apuestas",
        "descripcion": "Casas de apuestas y juegos de azar en línea.",
        "dominios": [
            "bet365.com", "pokerstars.com", "888.com", "betway.com",
            "williamhill.com",
        ],
        "activa": False,
    },
    "adultos": {
        "titulo": "Contenido para adultos",
        "descripcion": "Sitios de contenido para adultos.",
        "dominios": [
            "pornhub.com", "xvideos.com", "xhamster.com", "xnxx.com",
        ],
        "activa": False,
    },
    "torrent": {
        "titulo": "Torrents y descargas P2P",
        "descripcion": "Trackers y portales de descarga P2P.",
        "dominios": [
            "thepiratebay.org", "1337x.to", "yts.mx", "rarbg.to",
            "rutracker.org", "limetorrents.info",
        ],
        "activa": False,
    },
}

CONFIG_DEFECTO = {
    "habilitado": True,
    "categorias": {k: v["activa"] for k, v in CATEGORIAS_WEB.items()},
    "dominios_bloqueados": [],
    "dominios_permitidos": [],
}


def _cargar_json(clave, defecto):
    valor = db.obtener_config(clave)
    if valor is None:
        return json.loads(json.dumps(defecto))
    try:
        dato = json.loads(valor)
        if isinstance(dato, dict):
            return dato
    except (TypeError, ValueError):
        pass
    return json.loads(json.dumps(defecto))


def _guardar_json(clave, valor):
    try:
        db.guardar_config(
            clave, json.dumps(valor, ensure_ascii=False, separators=(",", ":")))
    except Exception:
        pass


def _normalizar_entrada(dominio):
    texto = str(dominio or "").strip().lower()
    if texto.startswith("*."):
        base = normalizar_dominio(texto[2:])
        if not base:
            raise ValueError("Dominio inválido")
        return "*." + base
    normal = normalizar_dominio(texto)
    if not normal or "." not in normal:
        raise ValueError("Dominio inválido")
    return normal


class FiltroWeb:
    def __init__(self):
        self._lock = threading.RLock()
        self._config = None
        self._stats = {
            "consultas": 0,
            "bloqueados": 0,
            "permitidos": 0,
            "por_categoria": {},
            "top_bloqueados": {},
        }

    def _cargar(self):
        with self._lock:
            if self._config is not None:
                return
            guardado = _cargar_json(CLAVE_WEBFILTER, CONFIG_DEFECTO)
            config = json.loads(json.dumps(CONFIG_DEFECTO))
            config["habilitado"] = bool(guardado.get("habilitado", True))
            categorias = guardado.get("categorias")
            if isinstance(categorias, dict):
                for cat in CONFIG_DEFECTO["categorias"]:
                    if cat in categorias:
                        config["categorias"][cat] = bool(categorias[cat])
            for lista in ("dominios_bloqueados", "dominios_permitidos"):
                valores = guardado.get(lista)
                if isinstance(valores, list):
                    limpios = []
                    for v in valores:
                        try:
                            n = _normalizar_entrada(v)
                        except ValueError:
                            continue
                        if n not in limpios:
                            limpios.append(n)
                    config[lista] = limpios
            self._config = config

    def _guardar(self):
        _guardar_json(CLAVE_WEBFILTER, self._config)

    def configurar(self, habilitado=None, categorias=None):
        self._cargar()
        with self._lock:
            if habilitado is not None:
                self._config["habilitado"] = bool(habilitado)
            if isinstance(categorias, dict):
                for cat, valor in categorias.items():
                    if cat not in CATEGORIAS_WEB:
                        raise ValueError(f"Categoría desconocida: {cat}")
                    self._config["categorias"][cat] = bool(valor)
            self._guardar()
            return self.estado()["config"]

    def agregar_dominio(self, dominio, lista="bloqueados"):
        self._cargar()
        if lista not in ("bloqueados", "permitidos"):
            raise ValueError("Lista inválida")
        normal = _normalizar_entrada(dominio)
        clave = f"dominios_{lista}"
        with self._lock:
            if normal in self._config[clave]:
                raise ValueError("El dominio ya está en la lista")
            self._config[clave].append(normal)
            self._guardar()
            return normal

    def eliminar_dominio(self, dominio, lista="bloqueados"):
        self._cargar()
        if lista not in ("bloqueados", "permitidos"):
            raise ValueError("Lista inválida")
        try:
            normal = _normalizar_entrada(dominio)
        except ValueError:
            normal = str(dominio or "").strip().lower()
        clave = f"dominios_{lista}"
        with self._lock:
            antes = len(self._config[clave])
            self._config[clave] = [d for d in self._config[clave] if d != normal]
            if len(self._config[clave]) == antes:
                raise ValueError("El dominio no está en la lista")
            self._guardar()
            return True

    def evaluar_dominio(self, dominio):
        self._cargar()
        dom = normalizar_dominio(dominio)
        if not dom:
            return {"dominio": "", "bloqueado": False, "categoria": None,
                    "motivo": "Dominio inválido", "coincidencia": None}
        with self._lock:
            habilitado = self._config["habilitado"]
            permitidos = list(self._config["dominios_permitidos"])
            bloqueados = list(self._config["dominios_bloqueados"])
            categorias = dict(self._config["categorias"])
        with self._lock:
            self._stats["consultas"] += 1
        if not habilitado:
            with self._lock:
                self._stats["permitidos"] += 1
            return {"dominio": dom, "bloqueado": False, "categoria": None,
                    "motivo": "Filtro web deshabilitado", "coincidencia": None}
        coincidencia = dominio_en_lista(dom, permitidos)
        if coincidencia:
            with self._lock:
                self._stats["permitidos"] += 1
            return {"dominio": dom, "bloqueado": False, "categoria": None,
                    "motivo": "Dominio en lista blanca", "coincidencia": coincidencia}
        coincidencia = dominio_en_lista(dom, bloqueados)
        if coincidencia:
            self._registrar_bloqueo(dom, "personalizada")
            return {"dominio": dom, "bloqueado": True, "categoria": "personalizada",
                    "motivo": "Dominio en lista de bloqueo", "coincidencia": coincidencia}
        for cat, activa in categorias.items():
            if not activa:
                continue
            info = CATEGORIAS_WEB.get(cat)
            if not info:
                continue
            coincidencia = dominio_en_lista(dom, info["dominios"])
            if coincidencia:
                self._registrar_bloqueo(dom, cat)
                return {
                    "dominio": dom, "bloqueado": True, "categoria": cat,
                    "motivo": f"Categoría bloqueada: {info['titulo']}",
                    "coincidencia": coincidencia,
                }
        with self._lock:
            self._stats["permitidos"] += 1
        return {"dominio": dom, "bloqueado": False, "categoria": None,
                "motivo": "Permitido", "coincidencia": None}

    def _registrar_bloqueo(self, dominio, categoria):
        with self._lock:
            self._stats["bloqueados"] += 1
            self._stats["por_categoria"][categoria] = (
                self._stats["por_categoria"].get(categoria, 0) + 1)
            top = self._stats["top_bloqueados"]
            top[dominio] = top.get(dominio, 0) + 1
            if len(top) > 200:
                # Conserva solo los 100 dominios más frecuentes.
                recorte = sorted(top.items(), key=lambda x: -x[1])[:100]
                self._stats["top_bloqueados"] = dict(recorte)

    def estado(self):
        self._cargar()
        with self._lock:
            catalogo = {}
            for cat, info in CATEGORIAS_WEB.items():
                catalogo[cat] = {
                    "titulo": info["titulo"],
                    "descripcion": info["descripcion"],
                    "dominios": list(info["dominios"]),
                    "activa": bool(self._config["categorias"].get(cat)),
                }
            top = sorted(self._stats["top_bloqueados"].items(),
                         key=lambda x: (-x[1], x[0]))[:15]
            return {
                "config": json.loads(json.dumps(self._config)),
                "catalogo": catalogo,
                "estadisticas": {
                    "consultas": self._stats["consultas"],
                    "bloqueados": self._stats["bloqueados"],
                    "permitidos": self._stats["permitidos"],
                    "por_categoria": dict(self._stats["por_categoria"]),
                    "top_bloqueados": [{"dominio": d, "total": n} for d, n in top],
                },
            }


filtro_web = FiltroWeb()
