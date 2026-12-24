import signal
import time as t

from web.web import *
from banner import mostrar_banner, animar_banner
from system.servidor import iniciar_honeypot, detener_honeypot


def pagina():
    print(f"Servidor web corriendo en http://localhost:{PUERTO} (Ctrl+C para detener)")


def _senal_terminacion(signum, frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, _senal_terminacion)
    try:
        mostrar_banner()
        print("Iniciando servidor...\n")
        pagina()
        t.sleep(1)
        print("Iniciando servicios (Ctrl+C para detener)...\n")

        iniciar_honeypot()

        try:
            from system.ngfw import motor as ngfw_motor
            ngfw_motor.iniciar_servicios()
        except Exception:
            pass


        animar_banner(lineas_abajo=5)
    except KeyboardInterrupt:
        print("\nDeteniendo Nocturnet...")
    finally:
        try:
            from system.ngfw import motor as ngfw_motor
            ngfw_motor.detener_servicios()
        except Exception:
            pass
        detener_honeypot()
