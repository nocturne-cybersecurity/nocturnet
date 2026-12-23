from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sys
import threading
import time
import webbrowser
from urllib.parse import parse_qs, urlparse

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

from system import answer, detector, protection, scan
from system.logs import registro

try:
    from web import dashboard
except ImportError:  # ejecución directa de web/web.py
    import dashboard

PUERTO = 8000
DIRECTORIO = os.path.join(RAIZ, "web")


class HandlerPanel(SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    # ------------------------------------------------------------------ helpers
    def _enviar_json(self, data, status=200):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _leer_json(self):
        try:
            largo = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            largo = 0
        if largo <= 0 or largo > 100_000:
            return {}
        try:
            datos = json.loads(self.rfile.read(largo).decode("utf-8") or "{}")
        except Exception:
            return {}
        return datos if isinstance(datos, dict) else {}

    @staticmethod
    def _entero(valor, defecto, minimo=1, maximo=500):
        try:
            n = int(valor)
        except (TypeError, ValueError):
            return defecto
        return max(minimo, min(maximo, n))

    # ------------------------------------------------------------------ GET
    def do_GET(self):
        ruta = urlparse(self.path)
        if ruta.path.startswith("/api/"):
            try:
                self._api_get(ruta.path, parse_qs(ruta.query))
            except ValueError as exc:
                self._enviar_json({"ok": False, "error": str(exc)}, 400)
            except Exception as exc:
                self._enviar_json({"ok": False, "error": str(exc)}, 500)
            return
        if ruta.path in ("/", "/index.html"):
            self.path = "/index.html"
        return super().do_GET()

    def _api_get(self, ruta, query):
        if ruta == "/api/estado":
            self._enviar_json(dashboard.payload_estado())
            return
        if ruta == "/api/eventos":
            tipo = (query.get("tipo") or [None])[0]
            if tipo and "," in tipo:
                tipo = [t.strip() for t in tipo.split(",") if t.strip()]
            severidad = (query.get("severidad") or [None])[0]
            ip = (query.get("ip") or [None])[0]
            q = (query.get("q") or [None])[0]
            detectados = (query.get("detectados") or [None])[0] in (
                "1", "true", "si", "sí")
            limite = self._entero((query.get("limite") or [100])[0], 100, 1, 2000)
            offset = self._entero((query.get("offset") or [0])[0], 0, 0, 1000000)
            self._enviar_json(dashboard.payload_eventos(
                tipo, severidad, ip, q, limite, offset, detectados))
            return
        if ruta == "/api/alertas":
            estado = (query.get("estado") or [None])[0]
            severidad = (query.get("severidad") or [None])[0]
            q = (query.get("q") or [None])[0]
            limite = self._entero((query.get("limite") or [100])[0], 100, 1, 2000)
            offset = self._entero((query.get("offset") or [0])[0], 0, 0, 1000000)
            self._enviar_json(dashboard.payload_alertas(
                estado, severidad, q, limite, offset))
            return
        if ruta == "/api/escaneos":
            self._enviar_json({"ok": True, "escaneos": scan.listar_escaneos(limite=30)})
            return
        if ruta == "/api/bloqueos":
            self._enviar_json({"ok": True, "proteccion": protection.estado()})
            return
        self._enviar_json({"ok": False, "error": "Ruta no encontrada"}, 404)

    # ------------------------------------------------------------------ POST
    def do_POST(self):
        ruta = urlparse(self.path)
        if not ruta.path.startswith("/api/"):
            self._enviar_json({"ok": False, "error": "Ruta no encontrada"}, 404)
            return
        datos = self._leer_json()
        try:
            self._api_post(ruta.path, datos)
        except ValueError as exc:
            self._enviar_json({"ok": False, "error": str(exc)}, 400)
        except RuntimeError as exc:
            self._enviar_json({"ok": False, "error": str(exc)}, 503)
        except Exception as exc:
            self._enviar_json({"ok": False, "error": str(exc)}, 500)

    def _api_post(self, ruta, datos):
        if ruta == "/api/alertas/resolver":
            if datos.get("todas"):
                n = registro.resolver_todas()
                self._enviar_json({"ok": True, "resueltas": n})
                return
            try:
                alerta_id = int(datos.get("id"))
            except (TypeError, ValueError):
                raise ValueError("Falta el id de la alerta")
            alerta = registro.resolver_alerta(alerta_id)
            self._enviar_json({"ok": True, "alerta": alerta})
            return

        if ruta == "/api/proteccion":
            antes = protection.esta_protegido()
            estado = protection.configurar(
                protegido=datos.get("protegido"),
                auto_respuesta=datos.get("auto_respuesta"),
            )
            if estado["protegido"] != antes:
                if estado["protegido"]:
                    registro.agregar_evento(
                        "sistema", "info", "Protección activada",
                        "El motor de protección en tiempo real volvió a estar activo.")
                else:
                    registro.agregar_evento(
                        "sistema", "media", "Protección desactivada",
                        "La protección en tiempo real fue desactivada manualmente.")
            self._enviar_json({"ok": True, "proteccion": estado})
            return

        if ruta == "/api/bloquear":
            ip = str(datos.get("ip") or "").strip()
            motivo = str(datos.get("motivo") or "Bloqueo manual").strip()[:160]
            duracion = self._entero(datos.get("duracion") or 1800, 1800, 0, 86400)
            bloqueo = answer.bloquear_manual(ip, motivo=motivo, duracion=duracion)
            self._enviar_json({"ok": True, "bloqueo": bloqueo})
            return

        if ruta == "/api/desbloquear":
            ip = str(datos.get("ip") or "").strip()
            if not answer.desbloquear_manual(ip):
                raise ValueError("La IP no estaba bloqueada")
            self._enviar_json({"ok": True})
            return

        if ruta == "/api/escanear":
            objetivo = datos.get("objetivo") or "127.0.0.1"
            puertos = datos.get("puertos") or "1-2000"
            job = scan.iniciar_escaneo_nmap(objetivo, puertos)
            self._enviar_json({"ok": True, "job": job})
            return

        if ruta == "/api/limpiar":
            que = str(datos.get("que") or "todo").lower()
            if que not in ("todo", "eventos", "alertas"):
                raise ValueError("Parámetro 'que' inválido")
            registro.limpiar(que)
            if que in ("todo", "eventos"):
                detector.reiniciar()
                scan.limpiar()
            self._enviar_json({"ok": True})
            return

        self._enviar_json({"ok": False, "error": "Ruta no encontrada"}, 404)


class ServidorPanel(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        # Silenciar errores de conexiones cortadas (p. ej. escaneos Nmap al 8000)
        pass


handler = partial(HandlerPanel, directory=DIRECTORIO)
servidor = ServidorPanel(("localhost", PUERTO), handler)

hilo_servidor = threading.Thread(target=servidor.serve_forever, daemon=True)
hilo_servidor.start()


# Abre el navegador en un hilo separado para no bloquear el servidor
# Firefox no funciona como root, asi que solo se intenta si no somos root
def abrir_navegador():
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return
    try:
        webbrowser.open(f"http://localhost:{PUERTO}")
    except Exception:
        pass


threading.Timer(1.5, abrir_navegador).start()
