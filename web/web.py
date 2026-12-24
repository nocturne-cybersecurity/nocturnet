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

from system import answer, detector, discord, protection, scan
from system.logs import registro
from system.ngfw import auditoria as ngfw_auditoria
from system.ngfw import ddos as ngfw_ddos
from system.ngfw import dnsproxy as ngfw_dnsproxy
from system.ngfw import forward as ngfw_forward
from system.ngfw import ips as ngfw_ips
from system.ngfw import motor as ngfw_motor
from system.ngfw import nat as ngfw_nat
from system.ngfw import reglas as ngfw_reglas
from system.ngfw import vpn as ngfw_vpn
from system.ngfw import webfilter as ngfw_webfilter
from system.ngfw.estado import estado_conexiones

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

    @staticmethod
    def _presente(datos, clave):
        """Devuelve el valor si la clave está presente y no es None."""
        if clave in datos and datos[clave] is not None:
            return datos[clave]
        return None

    @staticmethod
    def _bool(datos, clave):
        if clave not in datos or datos[clave] is None:
            return None
        valor = datos[clave]
        if isinstance(valor, str):
            return valor.strip().lower() in ("1", "true", "si", "sí", "on")
        return bool(valor)

    def _enviar_csv(self, texto, nombre):
        body = texto.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/csv; charset=utf-8")
        self.send_header("Content-Disposition", f'attachment; filename="{nombre}"')
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    # ------------------------------------------------------------------ GET
    def do_GET(self):
        ruta = urlparse(self.path)
        if ruta.path.startswith("/api/"):
            try:
                if ruta.path == "/api/auditoria/export":
                    query = parse_qs(ruta.query)
                    accion = (query.get("accion") or [None])[0] or None
                    etapa = (query.get("etapa") or [None])[0] or None
                    q = (query.get("q") or [None])[0] or None
                    limite = self._entero(
                        (query.get("limite") or [10000])[0], 10000, 1, 20000)
                    self._enviar_csv(
                        ngfw_auditoria.exportar_csv(
                            accion=accion, etapa=etapa, q=q, limite=limite),
                        "nocturnet-auditoria.csv")
                    return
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
        if ruta == "/api/discord":
            self._enviar_json({"ok": True, "discord": discord.estado()})
            return
        if ruta in ("/api/auditoria", "/api/ngfw/auditoria"):
            accion = (query.get("accion") or [None])[0] or None
            etapa = (query.get("etapa") or [None])[0] or None
            q = (query.get("q") or [None])[0] or None
            limite = self._entero((query.get("limite") or [100])[0], 100, 1, 1000)
            offset = self._entero((query.get("offset") or [0])[0], 0, 0, 1000000)
            self._enviar_json(dashboard.payload_auditoria(
                accion, etapa, q, limite, offset))
            return
        if ruta == "/api/ngfw":
            self._enviar_json({"ok": True, "ngfw": ngfw_motor.estado()})
            return
        if ruta == "/api/ngfw/reglas":
            self._enviar_json({
                "ok": True,
                "reglas": ngfw_reglas.reglas.listar_reglas(),
                "politica_defecto": ngfw_reglas.reglas.politica_defecto,
            })
            return
        if ruta == "/api/ngfw/zonas":
            self._enviar_json({"ok": True, **ngfw_reglas.reglas.estado_zonas()})
            return
        if ruta == "/api/ngfw/apps":
            self._enviar_json({"ok": True, **ngfw_reglas.reglas.estado_apps()})
            return
        if ruta == "/api/ngfw/estado":
            self._enviar_json({
                "ok": True, **estado_conexiones.estadisticas()})
            return
        if ruta == "/api/ngfw/nat":
            self._enviar_json({
                "ok": True, "nat": ngfw_nat.nat.estado(),
                "forward": ngfw_forward.estado()})
            return
        if ruta == "/api/ngfw/ips":
            self._enviar_json({"ok": True, "ips": ngfw_ips.ips.estado()})
            return
        if ruta == "/api/ngfw/ddos":
            self._enviar_json({"ok": True, "ddos": ngfw_ddos.ddos.estado()})
            return
        if ruta == "/api/ngfw/webfilter":
            self._enviar_json({
                "ok": True, "webfilter": ngfw_webfilter.filtro_web.estado(),
                "dnsproxy": ngfw_dnsproxy.proxy_dns.estado()})
            return
        if ruta == "/api/ngfw/vpn":
            self._enviar_json({"ok": True, "vpn": ngfw_vpn.gestor.estado()})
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

    @staticmethod
    def _id_requerido(datos, nombre="id"):
        try:
            return int(datos.get(nombre))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Falta o es inválido el campo '{nombre}'") from exc

    @staticmethod
    def _lista_texto(valor):
        if isinstance(valor, (list, tuple)):
            return [str(v).strip() for v in valor if str(v).strip()]
        if isinstance(valor, str):
            limpio = valor.replace("\n", ",").replace(";", ",")
            return [v.strip() for v in limpio.split(",") if v.strip()]
        return []

    def _nat_auto_sync(self):
        try:
            if ngfw_nat.nat.config().get("habilitado"):
                ngfw_nat.nat.sincronizar_sistema()
        except Exception:
            pass

    def _forward_auto_refrescar(self):
        try:
            if ngfw_nat.nat.config().get("reenviador"):
                ngfw_forward.reiniciar()
        except Exception:
            pass

    def _api_post(self, ruta, datos):
        # ---------------------------------------------------------- Discord
        if ruta == "/api/discord":
            estado = discord.configurar(
                webhook=self._presente(datos, "webhook"),
                activo=self._bool(datos, "activo"),
                severidad_minima=self._presente(datos, "severidad_minima"),
                nombre=self._presente(datos, "nombre"),
            )
            self._enviar_json({"ok": True, "discord": estado})
            return

        if ruta == "/api/discord/probar":
            resultado = discord.probar(
                webhook=self._presente(datos, "webhook"),
                mensaje=self._presente(datos, "mensaje"),
            )
            self._enviar_json({
                "ok": True, "resultado": resultado,
                "discord": discord.estado(),
            })
            return

        # ---------------------------------------------------------- NGFW: reglas
        if ruta == "/api/ngfw/reglas":
            regla = ngfw_reglas.reglas.agregar_regla(datos)
            self._enviar_json({"ok": True, "regla": regla})
            return

        if ruta == "/api/ngfw/reglas/actualizar":
            regla_id = self._id_requerido(datos)
            cambios = {k: v for k, v in datos.items() if k != "id"}
            regla = ngfw_reglas.reglas.actualizar_regla(regla_id, cambios)
            self._enviar_json({"ok": True, "regla": regla})
            return

        if ruta == "/api/ngfw/reglas/eliminar":
            ngfw_reglas.reglas.eliminar_regla(self._id_requerido(datos))
            self._enviar_json({
                "ok": True, "reglas": ngfw_reglas.reglas.listar_reglas()})
            return

        if ruta == "/api/ngfw/politica_defecto":
            accion = ngfw_reglas.reglas.configurar_politica_defecto(
                datos.get("accion"))
            self._enviar_json({"ok": True, "politica_defecto": accion})
            return

        # ---------------------------------------------------------- NGFW: zonas
        if ruta == "/api/ngfw/zonas":
            cidrs = self._lista_texto(datos.get("cidrs"))
            zona = ngfw_reglas.reglas.agregar_zona(
                datos.get("nombre"), datos.get("descripcion", ""),
                cidrs=cidrs, vlan=datos.get("vlan"))
            self._enviar_json({
                "ok": True, "zona": zona, **ngfw_reglas.reglas.estado_zonas()})
            return

        if ruta == "/api/ngfw/zonas/eliminar":
            ngfw_reglas.reglas.eliminar_zona(datos.get("nombre"))
            self._enviar_json({
                "ok": True, **ngfw_reglas.reglas.estado_zonas()})
            return

        if ruta == "/api/ngfw/zonas/politica":
            resultado = ngfw_reglas.reglas.configurar_politica(
                datos.get("origen"), datos.get("destino"), datos.get("accion"))
            self._enviar_json({
                "ok": True, "politica": resultado,
                **ngfw_reglas.reglas.estado_zonas()})
            return

        # ---------------------------------------------------------- NGFW: apps
        if ruta == "/api/ngfw/apps":
            regla = ngfw_reglas.reglas.agregar_app_regla(
                datos.get("objetivo"), datos.get("accion", "bloquear"))
            self._enviar_json({
                "ok": True, "regla": regla,
                **ngfw_reglas.reglas.estado_apps()})
            return

        if ruta == "/api/ngfw/apps/eliminar":
            ngfw_reglas.reglas.eliminar_app_regla(self._id_requerido(datos))
            self._enviar_json({
                "ok": True, **ngfw_reglas.reglas.estado_apps()})
            return

        # ---------------------------------------------------------- NGFW: motor
        if ruta == "/api/ngfw/evaluar":
            entrada = datos.get("flujo")
            if not isinstance(entrada, dict):
                entrada = {k: v for k, v in datos.items()
                           if k not in ("auditar", "flujo")}
            auditar = self._bool(datos, "auditar")
            if auditar is None:
                auditar = True
            resultado = ngfw_motor.motor.evaluar_flujo(
                entrada, auditar=auditar)
            self._enviar_json({"ok": True, "resultado": resultado})
            return

        if ruta == "/api/ngfw/estado/limpiar":
            estado_conexiones.limpiar()
            self._enviar_json({
                "ok": True, **estado_conexiones.estadisticas()})
            return

        # ---------------------------------------------------------- NGFW: NAT
        if ruta == "/api/ngfw/nat/global":
            ngfw_nat.nat.configurar_global(
                habilitado=self._bool(datos, "habilitado"),
                reenviador=self._bool(datos, "reenviador"))
            self._enviar_json({
                "ok": True, "nat": ngfw_nat.nat.estado(),
                "forward": ngfw_forward.estado()})
            return

        if ruta == "/api/ngfw/nat/snat":
            regla = ngfw_nat.nat.agregar_snat(
                datos.get("regla") if isinstance(datos.get("regla"), dict)
                else datos)
            self._nat_auto_sync()
            self._enviar_json({
                "ok": True, "regla": regla,
                "nat": ngfw_nat.nat.estado()})
            return

        if ruta == "/api/ngfw/nat/snat/eliminar":
            ngfw_nat.nat.eliminar_snat(self._id_requerido(datos))
            self._nat_auto_sync()
            self._enviar_json({
                "ok": True, "nat": ngfw_nat.nat.estado(),
                "forward": ngfw_forward.estado()})
            return

        if ruta == "/api/ngfw/nat/portforward":
            regla = ngfw_nat.nat.agregar_port_forward(
                datos.get("regla") if isinstance(datos.get("regla"), dict)
                else datos)
            self._nat_auto_sync()
            self._forward_auto_refrescar()
            self._enviar_json({
                "ok": True, "regla": regla,
                "nat": ngfw_nat.nat.estado(),
                "forward": ngfw_forward.estado()})
            return

        if ruta == "/api/ngfw/nat/portforward/eliminar":
            ngfw_nat.nat.eliminar_port_forward(self._id_requerido(datos))
            self._nat_auto_sync()
            self._forward_auto_refrescar()
            self._enviar_json({
                "ok": True, "nat": ngfw_nat.nat.estado(),
                "forward": ngfw_forward.estado()})
            return

        if ruta == "/api/ngfw/nat/sincronizar":
            sincronizacion = ngfw_nat.nat.sincronizar_sistema()
            self._enviar_json({
                "ok": True, "sincronizacion": sincronizacion,
                "nat": ngfw_nat.nat.estado()})
            return

        if ruta == "/api/ngfw/nat/limpiar":
            sincronizacion = ngfw_nat.nat.limpiar_sistema()
            self._enviar_json({
                "ok": True, "sincronizacion": sincronizacion,
                "nat": ngfw_nat.nat.estado()})
            return

        if ruta == "/api/ngfw/forward/iniciar":
            self._enviar_json({
                "ok": True, "forward": ngfw_forward.iniciar()})
            return

        if ruta == "/api/ngfw/forward/detener":
            self._enviar_json({
                "ok": True, "forward": ngfw_forward.detener()})
            return

        if ruta == "/api/ngfw/forward/reiniciar":
            self._enviar_json({
                "ok": True, "forward": ngfw_forward.reiniciar()})
            return

        # ---------------------------------------------------------- NGFW: IPS
        if ruta == "/api/ngfw/ips/config":
            categorias = datos.get("categorias")
            if categorias is not None and not isinstance(categorias, dict):
                raise ValueError("Categorías IPS inválidas")
            firmas = self._presente(datos, "firmas_deshabilitadas")
            estado = ngfw_ips.ips.configurar(
                habilitado=self._bool(datos, "habilitado"),
                modo=self._presente(datos, "modo"),
                severidad_minima=self._presente(datos, "severidad_minima"),
                duracion_bloqueo=self._presente(datos, "duracion_bloqueo"),
                categorias=categorias,
                firmas_deshabilitadas=firmas,
            )
            self._enviar_json({
                "ok": True, "config": estado,
                "ips": ngfw_ips.ips.estado()})
            return

        if ruta == "/api/ngfw/ips/reset":
            self._enviar_json({
                "ok": True, "ips": ngfw_ips.ips.reiniciar_estadisticas()})
            return

        # ---------------------------------------------------------- NGFW: DDoS
        if ruta == "/api/ngfw/ddos/config":
            ngfw_ddos.ddos.configurar(
                habilitado=self._bool(datos, "habilitado"),
                limite_conexiones=self._presente(datos, "limite_conexiones"),
                ventana_conexiones=self._presente(datos, "ventana_conexiones"),
                limite_syn=self._presente(datos, "limite_syn"),
                ventana_syn=self._presente(datos, "ventana_syn"),
                limite_global=self._presente(datos, "limite_global"),
                ventana_global=self._presente(datos, "ventana_global"),
                bloqueo_auto=self._bool(datos, "bloqueo_auto"),
                duracion_bloqueo=self._presente(datos, "duracion_bloqueo"),
                umbral_puertos=self._presente(datos, "umbral_puertos"),
            )
            self._enviar_json({
                "ok": True, "ddos": ngfw_ddos.ddos.estado()})
            return

        if ruta == "/api/ngfw/ddos/reset":
            self._enviar_json({
                "ok": True, "ddos": ngfw_ddos.ddos.reiniciar()})
            return

        # ---------------------------------------------------------- NGFW: web/DNS
        if ruta == "/api/ngfw/webfilter/config":
            categorias = datos.get("categorias")
            if categorias is not None and not isinstance(categorias, dict):
                raise ValueError("Categorías web inválidas")
            ngfw_webfilter.filtro_web.configurar(
                habilitado=self._bool(datos, "habilitado"),
                categorias=categorias)
            self._enviar_json({
                "ok": True,
                "webfilter": ngfw_webfilter.filtro_web.estado()})
            return

        if ruta == "/api/ngfw/webfilter/dominio":
            lista = str(datos.get("lista") or "bloqueados").strip().lower()
            if lista not in ("bloqueados", "permitidos"):
                raise ValueError("Lista inválida (bloqueados o permitidos)")
            accion = str(datos.get("accion") or "agregar").strip().lower()
            if accion == "eliminar":
                ngfw_webfilter.filtro_web.eliminar_dominio(
                    datos.get("dominio"), lista)
            elif accion == "agregar":
                ngfw_webfilter.filtro_web.agregar_dominio(
                    datos.get("dominio"), lista)
            else:
                raise ValueError("Acción inválida (agregar o eliminar)")
            self._enviar_json({
                "ok": True,
                "webfilter": ngfw_webfilter.filtro_web.estado()})
            return

        if ruta == "/api/ngfw/webfilter/evaluar":
            resultado = ngfw_webfilter.filtro_web.evaluar_dominio(
                datos.get("dominio"))
            self._enviar_json({"ok": True, "resultado": resultado})
            return

        if ruta == "/api/ngfw/dnsproxy":
            estado = ngfw_dnsproxy.proxy_dns.configurar(
                activo=self._bool(datos, "activo"),
                host=self._presente(datos, "host"),
                puerto=self._presente(datos, "puerto"),
                servidor=self._presente(datos, "servidor"),
                puerto_servidor=self._presente(datos, "puerto_servidor"),
            )
            self._enviar_json({"ok": True, "dnsproxy": estado})
            return

        # ---------------------------------------------------------- NGFW: VPN
        if ruta == "/api/ngfw/vpn/config":
            seccion = str(datos.get("seccion") or "").strip().lower()
            if not seccion:
                raise ValueError("Falta la sección VPN")
            if isinstance(datos.get("datos"), dict):
                cambios = dict(datos["datos"])
            else:
                cambios = {k: v for k, v in datos.items()
                           if k not in ("seccion", "datos")}
            for clave in ("clave_privada", "clave_publica",
                          "preshared_key", "psk"):
                if cambios.get(clave) in ("••••••••", "********", "…"):
                    cambios.pop(clave, None)
            ngfw_vpn.gestor.configurar(seccion, cambios)
            self._enviar_json({
                "ok": True, "vpn": ngfw_vpn.gestor.estado()})
            return

        if ruta == "/api/ngfw/vpn/aplicar":
            seccion = str(datos.get("seccion") or "").strip().lower()
            ngfw_vpn.gestor.aplicar(seccion)
            self._enviar_json({
                "ok": True, "vpn": ngfw_vpn.gestor.estado()})
            return

        if ruta == "/api/ngfw/vpn/detener":
            seccion = str(datos.get("seccion") or "").strip().lower()
            ngfw_vpn.gestor.detener(seccion)
            self._enviar_json({
                "ok": True, "vpn": ngfw_vpn.gestor.estado()})
            return

        if ruta == "/api/ngfw/vpn/claves":
            claves = ngfw_vpn.gestor.generar_claves()
            self._enviar_json({"ok": True, "claves": claves})
            return

        if ruta == "/api/ngfw/vpn/peer":
            peer = ngfw_vpn.gestor.agregar_peer(datos)
            self._enviar_json({
                "ok": True, "peer": peer,
                "vpn": ngfw_vpn.gestor.estado()})
            return

        if ruta == "/api/ngfw/vpn/peer/eliminar":
            ngfw_vpn.gestor.eliminar_peer(self._id_requerido(datos))
            self._enviar_json({
                "ok": True, "vpn": ngfw_vpn.gestor.estado()})
            return

        # ---------------------------------------------------------- NGFW: auditoría
        if ruta == "/api/ngfw/auditoria/limpiar":
            ngfw_auditoria.limpiar()
            self._enviar_json({
                "ok": True, "auditoria": ngfw_auditoria.estadisticas()})
            return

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
