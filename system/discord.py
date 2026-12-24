"""Integración con Discord mediante webhook para enviar alertas.

Las alertas se encolan y se envían desde un hilo en segundo plano para no
bloquear al detector ni al servidor web. La URL del webhook se valida para
aceptar únicamente webhooks de Discord y nunca se devuelve completa a la API
(se enmascara el token). No requiere dependencias externas: usa urllib.
"""

import json
import queue
import re
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from datetime import datetime, timezone
from urllib.parse import urlsplit

from system import db
from system.util import hora_texto

SEVERIDADES = ("info", "baja", "media", "alta", "critica")
ORDEN_SEVERIDAD = {s: i for i, s in enumerate(SEVERIDADES)}

CLAVE_WEBHOOK = "discord_webhook"
CLAVE_ACTIVO = "discord_activo"
CLAVE_SEVERIDAD = "discord_severidad"
CLAVE_NOMBRE = "discord_nombre"

_HOSTS_DISCORD = {
    "discord.com",
    "discordapp.com",
    "ptb.discord.com",
    "canary.discord.com",
}
_RUTA_WEBHOOK = re.compile(
    r"^/api/(?:v\d+/)?webhooks/\d{5,25}/[A-Za-z0-9._-]{20,250}$")
_TOKEN_RE = re.compile(r"(/webhooks/\d+/)[^/\s]+")

_COLORES = {
    "info": 0x8B98A8,
    "baja": 0x38BDF8,
    "media": 0xF59E0B,
    "alta": 0xFB923C,
    "critica": 0xEF4444,
}


def validar_webhook(url):
    """Valida una URL de webhook de Discord y devuelve la URL limpia.

    Lanza ValueError si el esquema, host o ruta no corresponden a un webhook
    de Discord. Restringir el host evita SSRF desde el panel.
    """
    texto = str(url or "").strip()
    if not texto:
        raise ValueError("La URL del webhook está vacía")
    if len(texto) > 500 or any(ord(c) < 33 for c in texto):
        raise ValueError("URL de webhook inválida")
    partes = urlsplit(texto)
    if partes.scheme != "https":
        raise ValueError("El webhook debe usar https://")
    if partes.hostname not in _HOSTS_DISCORD:
        raise ValueError("El webhook debe pertenecer a discord.com o discordapp.com")
    if partes.port not in (None, 443):
        raise ValueError("Puerto no permitido para el webhook de Discord")
    if partes.username or partes.password or partes.query or partes.fragment:
        raise ValueError("La URL del webhook contiene componentes no permitidos")
    if not _RUTA_WEBHOOK.match(partes.path or ""):
        raise ValueError("La ruta no tiene el formato de un webhook de Discord")
    return f"https://{partes.hostname}{partes.path}"


def enmascarar_webhook(url):
    texto = str(url or "").strip()
    if not texto:
        return ""
    partes = urlsplit(texto)
    if partes.hostname:
        ruta = _TOKEN_RE.sub(r"\1••••••••", partes.path or "")
        return f"https://{partes.hostname}{ruta}"
    return _TOKEN_RE.sub(r"\1••••••••", texto)


def _sanear_error(texto, url=""):
    salida = str(texto or "")
    if url:
        salida = salida.replace(url, enmascarar_webhook(url))
    salida = re.sub(r"https?://[^\s]+", lambda m: enmascarar_webhook(m.group(0)), salida)
    salida = _TOKEN_RE.sub(r"\1••••••••", salida)
    return salida[:400]


def _recortar(texto, maximo):
    texto = str(texto or "")
    if len(texto) <= maximo:
        return texto
    return texto[: maximo - 1] + "…"


class Discord:
    def __init__(self):
        self._lock = threading.RLock()
        self._cargado = False
        self._webhook = ""
        self._activo = False
        self._severidad = "alta"
        self._nombre = "Nocturnet"
        self._cola = queue.Queue(maxsize=300)
        self._worker = None
        self._historial = deque(maxlen=50)
        self._stats = {
            "encolados": 0,
            "enviados": 0,
            "fallidos": 0,
            "descartados": 0,
        }

    # ------------------------------------------------------------------ config
    def _cargar(self):
        with self._lock:
            if self._cargado:
                return
            self._cargado = True
            try:
                self._webhook = db.obtener_config(CLAVE_WEBHOOK, "") or ""
                valor = db.obtener_config(CLAVE_ACTIVO)
                if valor is not None:
                    self._activo = valor == "1"
                sev = db.obtener_config(CLAVE_SEVERIDAD)
                if sev in ORDEN_SEVERIDAD:
                    self._severidad = sev
                nombre = db.obtener_config(CLAVE_NOMBRE)
                if nombre:
                    self._nombre = _recortar(nombre, 80)
            except Exception:
                pass

    def configurar(self, webhook=None, activo=None, severidad_minima=None,
                   nombre=None):
        self._cargar()
        with self._lock:
            if webhook is not None:
                texto = str(webhook).strip()
                if texto:
                    texto = validar_webhook(texto)
                self._webhook = texto
                try:
                    db.guardar_config(CLAVE_WEBHOOK, self._webhook)
                except Exception:
                    pass
            if activo is not None:
                self._activo = bool(activo)
                try:
                    db.guardar_config(CLAVE_ACTIVO, "1" if self._activo else "0")
                except Exception:
                    pass
            if severidad_minima is not None:
                sev = str(severidad_minima).strip().lower()
                if sev not in ORDEN_SEVERIDAD:
                    raise ValueError("Severidad mínima inválida")
                self._severidad = sev
                try:
                    db.guardar_config(CLAVE_SEVERIDAD, sev)
                except Exception:
                    pass
            if nombre is not None:
                limpio = _recortar(str(nombre).strip() or "Nocturnet", 80)
                self._nombre = limpio
                try:
                    db.guardar_config(CLAVE_NOMBRE, limpio)
                except Exception:
                    pass
            return self.estado()

    def estado(self):
        self._cargar()
        with self._lock:
            return {
                "activo": self._activo,
                "configurado": bool(self._webhook),
                "webhook": enmascarar_webhook(self._webhook),
                "severidad_minima": self._severidad,
                "nombre": self._nombre,
                "estadisticas": dict(self._stats),
                "historial": list(self._historial),
                "colas": self._cola.qsize(),
            }

    # ------------------------------------------------------------------ payloads
    def _embed_alerta(self, alerta):
        sev = str(alerta.get("severidad") or "info").lower()
        color = _COLORES.get(sev, _COLORES["info"])
        campos = []
        if alerta.get("ip"):
            campos.append({"name": "IP origen", "value": _recortar(alerta["ip"], 1024), "inline": True})
        if alerta.get("puerto"):
            servicio = alerta.get("servicio") or ""
            valor = f"{alerta['puerto']}/tcp {servicio}".strip()
            campos.append({"name": "Puerto", "value": _recortar(valor, 1024), "inline": True})
        if alerta.get("tipo"):
            campos.append({"name": "Tipo", "value": _recortar(alerta["tipo"], 1024), "inline": True})
        if alerta.get("repeticiones") and int(alerta["repeticiones"]) > 1:
            campos.append({"name": "Repeticiones", "value": str(alerta["repeticiones"]), "inline": True})
        if alerta.get("id") is not None:
            campos.append({"name": "Alerta", "value": f"#{alerta['id']}", "inline": True})
        embed = {
            "title": _recortar(alerta.get("titulo") or "Alerta de seguridad", 256),
            "description": _recortar(alerta.get("descripcion") or alerta.get("mensaje") or "Detección del motor de Nocturnet.", 4000),
            "color": color,
            "fields": campos[:25],
            "footer": {"text": "Nocturnet · Security Center"},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        return {
            "username": self._nombre or "Nocturnet",
            "allowed_mentions": {"parse": []},
            "embeds": [embed],
        }

    def _payload_prueba(self, mensaje=None):
        embed = {
            "title": "Prueba de webhook correcta",
            "description": _recortar(
                mensaje or "Nocturnet puede enviar alertas a este canal de Discord.",
                4000),
            "color": 0x3B82F6,
            "footer": {"text": "Nocturnet · Security Center"},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        return {
            "username": self._nombre or "Nocturnet",
            "allowed_mentions": {"parse": []},
            "embeds": [embed],
        }

    # ------------------------------------------------------------------ envío
    def _enviar(self, url, payload):
        """Envía un payload al webhook. Devuelve (ok, detalle)."""
        cuerpo = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        intentos = 0
        while True:
            intentos += 1
            peticion = urllib.request.Request(
                url,
                data=cuerpo,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "Nocturnet/1.0 (+discord-webhook)",
                },
            )
            try:
                with urllib.request.urlopen(peticion, timeout=8) as respuesta:
                    codigo = getattr(respuesta, "status", 200)
                    respuesta.read(2048)
                if 200 <= codigo < 300:
                    return True, f"HTTP {codigo}"
                return False, f"HTTP {codigo}"
            except urllib.error.HTTPError as exc:
                detalle = _sanear_error(exc.reason or str(exc), url)
                if exc.code == 429 and intentos <= 2:
                    espera = 1.0
                    try:
                        datos = json.loads(exc.read().decode("utf-8") or "{}")
                        espera = min(3.0, max(0.2, float(datos.get("retry_after", 1))))
                    except Exception:
                        pass
                    time.sleep(espera)
                    continue
                if 500 <= exc.code < 600 and intentos <= 2:
                    time.sleep(0.8)
                    continue
                return False, f"HTTP {exc.code}: {detalle}"
            except Exception as exc:
                detalle = _sanear_error(exc, url)
                if intentos <= 2:
                    time.sleep(0.8)
                    continue
                return False, detalle

    def _asegurar_worker(self):
        with self._lock:
            if self._worker is not None and self._worker.is_alive():
                return
            self._worker = threading.Thread(
                target=self._bucle_envio, daemon=True, name="discord-webhook")
            self._worker.start()

    def _bucle_envio(self):
        while True:
            try:
                url, payload, titulo = self._cola.get(timeout=1.0)
            except queue.Empty:
                continue
            ok, detalle = self._enviar(url, payload)
            with self._lock:
                if ok:
                    self._stats["enviados"] += 1
                else:
                    self._stats["fallidos"] += 1
                self._historial.appendleft({
                    "ts": time.time(),
                    "hora": hora_texto(time.time()),
                    "ok": ok,
                    "titulo": _recortar(titulo, 120),
                    "detalle": detalle,
                })
            self._cola.task_done()

    def _encolar(self, url, payload, titulo):
        self._asegurar_worker()
        with self._lock:
            try:
                self._cola.put_nowait((url, payload, titulo))
                self._stats["encolados"] += 1
                return True
            except queue.Full:
                self._stats["descartados"] += 1
                return False

    def notificar_alerta(self, alerta):
        """Encola una alerta si la integración está activa y supera el filtro."""
        self._cargar()
        with self._lock:
            if not self._activo or not self._webhook:
                return False
            sev = str(alerta.get("severidad") or "info").lower()
            minimo = self._severidad
            if ORDEN_SEVERIDAD.get(sev, -1) < ORDEN_SEVERIDAD.get(minimo, 0):
                return False
            url = self._webhook
            payload = self._embed_alerta(alerta)
        return self._encolar(url, payload, alerta.get("titulo") or "Alerta")

    def probar(self, webhook=None, mensaje=None):
        """Envía un mensaje de prueba de forma síncrona y devuelve el resultado."""
        self._cargar()
        with self._lock:
            if webhook is not None and str(webhook).strip():
                url = validar_webhook(webhook)
            else:
                url = self._webhook
        if not url:
            raise ValueError("Configura primero la URL del webhook de Discord")
        payload = self._payload_prueba(mensaje)
        ok, detalle = self._enviar(url, payload)
        with self._lock:
            if ok:
                self._stats["enviados"] += 1
            else:
                self._stats["fallidos"] += 1
            self._historial.appendleft({
                "ts": time.time(),
                "hora": hora_texto(time.time()),
                "ok": ok,
                "titulo": "Prueba de webhook",
                "detalle": detalle,
            })
        if not ok:
            raise RuntimeError(f"Discord rechazó el webhook: {detalle}")
        return {"ok": True, "detalle": detalle}


discord = Discord()


def configurar(webhook=None, activo=None, severidad_minima=None, nombre=None):
    return discord.configurar(webhook, activo, severidad_minima, nombre)


def estado():
    return discord.estado()


def notificar_alerta(alerta):
    return discord.notificar_alerta(alerta)


def probar(webhook=None, mensaje=None):
    return discord.probar(webhook, mensaje)
