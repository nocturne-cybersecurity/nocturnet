# Nocturnet

Honeypot IDS en tiempo real con panel web en español y persistencia en SQLite.
Abre cientos de puertos señuelo TCP, detecta escaneos, bots, fuerza bruta e
intentos de hacking reales, responde con bloqueos automáticos y configura UFW
para exponer únicamente sus propios puertos señuelo.

![Banner de Nocturnet en la terminal](/images/logo_cli.png)

## Características

- **Honeypot TCP real** con ~1000 puertos señuelo frecuentes (FTP, SSH, Telnet,
  SMTP, HTTP, bases de datos, etc.) y banners estáticos; nunca ejecuta comandos
  ni levanta servicios reales.
- **Detección en tiempo real** de escaneos de puertos, `nmap -sS` (captura
  pasiva de SYN), `nmap -sT`, fuerza bruta en puertos de autenticación, bots y
  firmas de ataque (SQLi, XSS, traversal, inyección de comandos, exploits).
- **Respuesta automática**: bloqueo a nivel del honeypot para IPs externas en
  alertas de severidad alta o crítica (10 y 15 minutos), con opción de
  activar/desactivar la protección y la respuesta automática desde el panel.
- **Firewall UFW automático y seguro**: permite solo los puertos señuelo que el
  honeypot abrió realmente, sin tocar las reglas existentes ni exponer el panel.
  Las reglas se retiran al detener el programa.
- **Panel web en español** (solo `localhost:8000`) con tema claro/oscuro,
  vistas separadas, listados paginados y filtrables, gráficas y escaneos Nmap
  locales contra `127.0.0.1`.
- **Persistencia SQLite** de eventos, alertas, escaneos, bloqueos y
  configuración; el histórico se recupera al reiniciar.
- **Sin tráfico simulado**: todo lo que muestra el panel proviene de
  conexiones y escaneos reales. El tráfico loopback se ignora para evitar
  alertas falsas.
- **Banner ASCII animado** en la terminal con respeto a `NO_COLOR` y apagado
  limpio con `Ctrl+C` o `SIGTERM`.

## Requisitos

- **Python 3.10 o superior** (probado en Python 3.13). No requiere ningún
  paquete de `pip`: solo la biblioteca estándar.
- **Linux** (usa UFW, sockets crudos y `/proc/net/fib_trie`).
- Opcionales:
  - `ufw`: para la apertura automática de puertos en el firewall.
  - `nmap`: para lanzar escaneos locales desde el panel.
  - `sqlite3`: solo para consultar la base de datos desde la terminal.

```bash
# Debian/Ubuntu
sudo apt install python3 ufw nmap sqlite3
```

## Instalación y ejecución

No hay dependencias que instalar; `requirements.txt` solo contiene comentarios
y `pip install -r requirements.txt` no descarga nada.

```bash
# Recomendado: así se abren también los puertos privilegiados (<1024)
# y se aplican las reglas UFW automáticamente.
sudo python3 main.py
```

- Panel web: <http://localhost:8000> (escucha únicamente en `localhost`).
- El navegador se abre solo si se ejecuta como usuario normal (Firefox y otros
  navegadores no suelen arrancar como root).
- Al iniciar se muestra el banner animado y, debajo, el estado del servidor.
  `Ctrl+C` o `SIGTERM` detienen el honeypot, cierran los sockets y retiran las
  reglas UFW propias.

Sin `sudo` el programa también funciona: abre los puertos señuelo mayores de
1024, omite los privilegiados y no modifica UFW. El panel lo indica en la vista
**Protección**.

### Variables de entorno

| Variable | Por defecto | Descripción |
| --- | --- | --- |
| `NOCTURNET_HOST` | `0.0.0.0` | Interfaz en la que escucha el honeypot. Con `127.0.0.1` se limita a localhost y no se toca UFW. |
| `NOCTURNET_DB` | `data/nocturnet.db` | Ruta de la base de datos SQLite. Si la ruta del proyecto no es escribible se usa `~/.local/share/nocturnet/nocturnet.db`. |
| `NO_COLOR` | — | Si está definida, desactiva el color del banner (se sigue animando). |
| `NOCTURNET_UFW_BIN` | `ufw` del `PATH` | Ruta al binario de UFW (uso avanzado/pruebas). |
| `NOCTURNET_UFW_PERFILES` | `/etc/ufw/applications.d/nocturnet` | Archivo de perfiles UFW generado (uso avanzado/pruebas). |
| `NOCTURNET_UFW_RULES` / `NOCTURNET_UFW_RULES6` | `/etc/ufw/user.rules` y `/etc/ufw/user6.rules` | Rutas de reglas UFW para detectar reglas propias residuales (uso avanzado/pruebas). |

Ejemplos:

```bash
# Solo localhost (sin cambios en UFW)
NOCTURNET_HOST=127.0.0.1 python3 main.py

# Base de datos alternativa
NOCTURNET_DB=/ruta/nocturnet.db sudo python3 main.py

# Sin color en el banner
NO_COLOR=1 sudo python3 main.py
```

## Firewall (UFW) automático

Si Nocturnet se ejecuta como root, UFW está instalado y activo, y su política
entrante por defecto es `deny` o `reject`, el programa configura UFW
automáticamente al iniciar para que **solo los puertos señuelo que realmente ha
abierto el honeypot** sean accesibles desde el exterior:

- Crea perfiles propios (`Nocturnet Honeypot 1`, `2`, …) en
  `/etc/ufw/applications.d/nocturnet`, agrupando los puertos en rangos y bloques
  multiport TCP válidos (cada perfil ≤1000 caracteres).
- Añade únicamente reglas `ufw allow "Nocturnet Honeypot N" comment
  nocturnet-honeypot`. No modifica la política por defecto ni las reglas
  existentes del sistema (SSH, Apache, etc.).
- Solo pasa a UFW los puertos que el honeypot consiguió abrir de verdad: si un
  puerto está ocupado por un servicio real (por ejemplo SSH en 22 o CUPS en
  631), el honeypot lo omite y nunca lo añade a las reglas. El puerto 8000
  está reservado para el panel y nunca se abre como señuelo.
- La sincronización se ejecuta en segundo plano para no retrasar el arranque
  ni romper la animación del banner.
- Al detener Nocturnet (`Ctrl+C`, `SIGTERM` o parada normal) se eliminan las
  reglas y los perfiles temporales. Si el proceso muere de forma abrupta, las
  reglas propias se limpian y recalculan en el siguiente arranque.
- Si no se ejecuta con `sudo`, si UFW no está activo, si la política entrante
  por defecto es `allow`, si faltan permisos o si el honeypot escucha solo en
  localhost, no se toca UFW y el motivo se muestra en la vista **Protección**
  del panel.

Comprobación y limpieza manual:

```bash
sudo ufw status verbose
sudo ufw status numbered

# Retirar los perfiles propios si hiciera falta
sudo ufw delete allow "Nocturnet Honeypot 1"
```

Recomendaciones de seguridad:

- Ejecuta Nocturnet desde una consola local o una sesión SSH ya establecida; el
  programa no cambia tus reglas de administración ni la política por defecto.
- No ejecutes servicios reales en los puertos señuelo: si un puerto está
  ocupado, el honeypot lo omite y nunca lo añade a UFW.
- Antes de exponer el honeypot a Internet, revisa `sudo ufw status numbered` y
  limita el acceso administrativo a redes de confianza. UFW sigue denegando por
  defecto cualquier otro puerto.
- El bloqueo de IPs es interno al honeypot (cierra la conexión sin banner ni
  datos y sigue contando sus intentos); no crea reglas `deny` en UFW.

## Detección

- **Escaneos de puertos**: una sesión por IP cuenta todos los puertos distintos
  tocados. Con 8 o más puertos se genera un evento/alerta de tipo «escaneo»;
  con 18 o más, o si se detecta firma de herramienta, pasa a «Nmap».
- **Sesiones de escaneo**: se mantienen mientras no haya pausas de más de 15 s
  (máximo 300 s por sesión). El mismo evento y la misma alerta se actualizan
  con el total real de puertos y el último puerto/servicio; durante el
  enfriamiento de 45 s se reutiliza la alerta activa de la IP en lugar de crear
  spam, escalando su severidad si el ataque sube.
- **Captura SYN pasiva**: con root se usa un socket crudo para detectar
  escaneos half-open (`nmap -sS`) que nunca completan el handshake TCP. Solo
  cuenta SYN sin ACK hacia puertos señuelo activos, con destino en una IP local
  y origen no local. Si no hay permisos o el sistema no lo permite, se desactiva
  sin afectar al resto del honeypot.
- **Fuerza bruta**: 10 o más conexiones al mismo puerto de autenticación en
  30 s (cooldown de 60 s).
- **Bots y hacking**: análisis de User-Agent, rutas y payloads con patrones
  estrictos para reducir falsos positivos; los eventos de conexión normales se
  limitan a uno cada 30 s por IP.
- **Respuesta automática**: las alertas de severidad `alta` bloquean la IP
  externa 10 minutos y las `critica` 15 minutos. Las IPs locales o privadas
  nunca se bloquean. El bloqueo es interno al honeypot.
- **Sin ruido local**: el tráfico loopback (`127.0.0.1`, `::1`, IPv4 mapeada)
  se ignora por completo; los escaneos Nmap propios quedan registrados como
  trabajos, no como ataques.

## Panel web

Disponible en <http://localhost:8000> solo desde la máquina local.

![Panel principal de Nocturnet](images/panel_dashboard.png)

Incluye:

- **Panel**: resumen de eventos, alertas, escaneos, serie temporal y actividad
  reciente.
- **Alertas**: filtros por estado, severidad y texto, paginación y resolución
  individual o masiva.
- **Escaneos**: lanzador de Nmap contra `127.0.0.1`/`localhost`/`::1` (máximo
  2000 puertos) e histórico de trabajos y escaneos detectados.
- **Bots** e **Intentos de hacking**: listados filtrables con las detecciones
  correspondientes.

  ![Vista de Intentos de hacking](images/intentos_hacking.png)

- **Protección**: estado de los bloqueos, respuesta automática, estado del
  servidor, almacenamiento y reglas UFW del honeypot.

  ![Vista de Protección con las reglas UFW del honeypot](images/protection.png)

- Tema oscuro y claro persistente en el navegador.

La API JSON se sirve bajo `/api/` (`estado`, `eventos`, `alertas`, `escaneos`,
`bloqueos`, `alertas/resolver`, `proteccion`, `bloquear`, `desbloquear`,
`escanear`, `limpiar`). Las respuestas y los textos del servidor se escapan en
el HTML.

## Persistencia

SQLite guarda eventos, alertas, escaneos Nmap, IPs bloqueadas y configuración
(protección y respuesta automática). La base se crea en `data/nocturnet.db`; si
esa ubicación no es escribible se usa `~/.local/share/nocturnet/nocturnet.db`.
El histórico se recupera al reiniciar.

```bash
sqlite3 data/nocturnet.db \
  "SELECT hora, tipo, severidad, ip, titulo FROM eventos ORDER BY id DESC LIMIT 20;"
```

## Estructura del proyecto

```text
main.py                  Arranque, banner, señales y apagado limpio
banner.py                Banner ASCII animado y respeto a NO_COLOR
requirements.txt         Sin dependencias pip (solo comentarios)
services/
  servicios.py           Catálogo de puertos señuelo y banners estáticos
system/
  db.py                  SQLite, esquema, WAL y ruta alternativa
  logs.py                Eventos, alertas, estadísticas y consultas paginadas
  detector.py            Motor de detección y sesiones de escaneo
  alerts.py              Alertas con deduplicación y respuesta automática
  answer.py              Bloqueos automáticos y manuales
  protection.py          Lista de bloqueos y configuración persistente
  bots.py                Análisis de User-Agent y comportamiento de bots
  scan.py                Escaneos Nmap reales contra localhost
  servidor.py            Sockets señuelo, hilo de aceptación y sincronía UFW
  firewall.py            Perfiles y reglas UFW gestionadas
  sniffer.py             Captura pasiva de SYN (solo root)
  util.py                Utilidades de IPs, puertos y texto
web/
  web.py                 Servidor HTTP del panel y API
  dashboard.py           Respuestas JSON del panel
  index.html             Interfaz en español
  static/logic.js        Lógica del panel (tema, vistas, filtros)
  static/style.css       Estilos planos claro/oscuro
data/nocturnet.db        Base de datos local (se crea al ejecutar)
```

## Seguridad y buenas prácticas

- Ejecuta con `sudo` solo si necesitas puertos privilegiados, captura SYN y
  configuración automática de UFW; para pruebas locales usa
  `NOCTURNET_HOST=127.0.0.1 python3 main.py`.
- No expongas el panel web (8000) a Internet: escucha en `localhost` por diseño.
- Los banners y la lectura de datos son estáticos y limitados (unos pocos KB
  por conexión, timeouts cortos); el honeypot nunca ejecuta lo que recibe.
- Los puertos ocupados por servicios reales no se abren ni se añaden a UFW.
- Si ejecutas el honeypot en una máquina con servicios propios, revisa antes
  qué puertos están libres para no mezclar señuelos con servicios legítimos.

## Solución de problemas

- **UFW no se configuró**: revisa el motivo en la vista **Protección**. Las
  causas habituales son ejecutar sin `sudo`, UFW inactivo, política entrante
  `allow` o `NOCTURNET_HOST=127.0.0.1`.
- **Faltan puertos privilegiados** (por ejemplo 21, 22, 80, 443): ejecuta con
  `sudo`; sin root solo se abren los mayores de 1024 (y los que no estén
  ocupados).
- **No se detectan escaneos `nmap -sS`**: la captura SYN requiere root y
  `CAP_NET_RAW`; sin ella se siguen detectando conexiones completadas y
  escaneos `-sT`.
- **Los escaneos Nmap no arrancan**: instala `nmap` (`sudo apt install nmap`);
  solo se permite escanear `127.0.0.1`, `localhost` o `::1` con hasta 2000
  puertos.
- **Error al escribir la base de datos**: se usa automáticamente
  `~/.local/share/nocturnet/nocturnet.db`; también puedes fijar la ruta con
  `NOCTURNET_DB`.
- **El puerto 8000 está ocupado**: Nocturnet necesita `localhost:8000` para el
  panel; detén el proceso que lo esté usando antes de iniciar.
