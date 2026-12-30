# Palo Alto Console

Herramienta web para conectarse por SSH a firewalls PAN-OS y a Panorama, leer objetos, políticas de seguridad y NAT, y generar o aplicar cambios de configuración. También puede cargar la configuración desde un fichero exportado, sin conexión al equipo.

## Qué hace

- Guarda perfiles de firewall o Panorama (sin password).
- Dos formas de cargar la configuración: sesión SSH o subida de un fichero (XML o comandos `set`).
- Lee inventario: direcciones, grupos, servicios, reglas de seguridad y NAT.
- También lee la red: zonas, interfaces, virtual routers, IPSec, perfiles de red y SD-WAN.
- Permite un borrador local de sesión: editar nombres, IDs y algunos valores, y elegir qué entra en el export SET.
- Exporta la configuración cargada a comandos `set` para aplicarla en otro equipo.
- En Panorama trabaja sobre `shared` o un device-group, con `pre-rulebase` o `post-rulebase`, y elige un template para la red.
- Genera comandos `set` / `delete`.
- Aplica al **candidate** solo tras confirmación.
- El **commit** es un segundo paso confirmado.
- En Panorama, el **push** (`commit-all`) es un tercer paso confirmado.

Los cambios no se activan hasta el commit. En Panorama, el commit local no empuja la política a los firewalls hasta el push.

## Arranque con Docker

1. Copia el entorno de ejemplo:

```powershell
copy .env.example .env
```

2. Arranca:

```powershell
docker compose up --build
```

3. Abre [http://localhost:8080](http://localhost:8080).

El contenedor tiene que poder alcanzar el puerto SSH de management del firewall o de Panorama. En Docker Desktop para Windows eso suele funcionar si el host ya llega a esa IP.

`docker compose` lee `.env` para interpolar variables. Ese fichero no está en el repositorio (está en `.gitignore`). Si no existe `.env`, Compose usa los mismos valores que `.env.example` y que la app: `MOCK_SSH=false`, `APP_PASSWORD` vacío, `APP_PORT=8080`, `MAX_CONFIG_UPLOAD_MB=20`, `DATABASE_PATH=/data/paloalto.db`, `SESSION_TTL_SECONDS=28800`.

## Despliegue en Portainer (stack desde Git)

Este repositorio es Git **SHA-1**, así que Portainer puede clonarlo. No hace falta un `.env` en el repo: las variables se definen en el stack.

1. En Portainer: **Stacks → Add stack**.
2. Nombre, por ejemplo `paloalto-console`.
3. **Build method**: *Repository* (repositorio Git).
4. **Repository URL**: `https://github.com/adrift9/PANW_NGFW_Checker.git`
5. **Repository reference**: `refs/heads/main` (si el cambio de Compose aún no está en `main`, usa la rama del pull request, por ejemplo `refs/heads/cursor/portainer-compose-569d`).
6. **Compose path**: `docker-compose.yml`
7. El repositorio es público: no hace falta autenticación.
8. En **Environment variables** del stack puedes definir:

| Variable | Valor por defecto (si no la pones) |
| --- | --- |
| `MOCK_SSH` | `false` (SSH real). Pon `true` solo para demo sin equipo; el simulador parece una conexión real. |
| `APP_PASSWORD` | vacío = sin login; o una clave para proteger la UI |
| `APP_PORT` | `8080` |
| `DATABASE_PATH` | `/data/paloalto.db` |
| `MAX_CONFIG_UPLOAD_MB` | `20` |
| `SESSION_TTL_SECONDS` | `28800` (8 horas) |

9. **Deploy the stack**. Portainer clona el Git y construye la imagen (`build: .`).
10. Abre `http://<host>:8080` (o el puerto que hayas puesto en `APP_PORT`).

Para actualizar tras un `git push`: en el stack, **Pull and redeploy** (o un webhook de Git si lo tienes configurado).

No pegues solo el YAML en el editor web: el `build: .` necesita el `Dockerfile`, `backend/` y `frontend/` del clone.

## Actualizar el clon local (Windows)

Git no puede hacer fetch entre un clon **SHA-256** y un remoto **SHA-1**. El repo original pasó a `https://github.com/adrift9/PANW_NGFW_Checker-sha256`. **No uses `git remote set-url`** en el clon antiguo: hay que clonar de nuevo.

```powershell
cd D:\ruta\del\padre
if (Test-Path PANW_NGFW_Checker\.env) { copy PANW_NGFW_Checker\.env $env:TEMP\panw-ngfw.env }
Rename-Item PANW_NGFW_Checker PANW_NGFW_Checker-sha256-old
git clone https://github.com/adrift9/PANW_NGFW_Checker.git
if (Test-Path $env:TEMP\panw-ngfw.env) { copy $env:TEMP\panw-ngfw.env PANW_NGFW_Checker\.env }
cd PANW_NGFW_Checker
git rev-parse --show-object-format
```

Debe decir `sha1`. Luego, como antes: `docker compose up --build`.

Si **ya** clonaste este repositorio SHA-1 (no el original), basta `git pull` en esa carpeta. El clon antiguo SHA-256 no se reutiliza.

## Variables

| Variable | Uso |
| --- | --- |
| `APP_PASSWORD` | Si tiene valor, la UI pide login. Vacío = sin login, solo laboratorio. Por defecto vacío. |
| `MOCK_SSH` | `true` simula un firewall y un Panorama en memoria. Por defecto `false` (SSH real). El modo simulado parece una conexión real; no lo actives sin querer. |
| `DATABASE_PATH` | SQLite de perfiles e historial. En el contenedor, por defecto `/data/paloalto.db`. |
| `APP_PORT` | Puerto publicado, por defecto `8080`. |
| `MAX_CONFIG_UPLOAD_MB` | Tamaño máximo del fichero de configuración, por defecto `20` MB. |
| `SESSION_TTL_SECONDS` | Caducidad de la sesión de la UI, por defecto `28800` (8 horas). |

Para una demo sin equipo real:

```powershell
# en .env
MOCK_SSH=true
```

Luego crea un perfil cualquiera y conecta con cualquier password no vacío. Al conectar se importa la running-config simulada y el inventario queda relleno. Si el host contiene `pano`, el simulador responde como Panorama.

Con `MOCK_SSH=true` la aplicación **no abre SSH** hacia el host del perfil. El simulador se identifica como `pa-lab` o `panorama-lab`. La interfaz muestra el aviso **Modo simulado (MOCK_SSH=true): no se ha conectado a ningún equipo real** y la pastilla **Modo simulado**.

## Uso real por SSH

1. Deja `MOCK_SSH=false`.
2. Crea un perfil con la IP de management, usuario y tipo (firewall o Panorama).
3. Conecta con el password SSH. No se guarda. Si la conexión es real, el estado muestra el hostname, modelo, serial y versión PAN-OS que devolvió el equipo. Si `show system info` no trae hostname o el equipo rechaza un comando, la conexión falla.
4. Al conectar, la aplicación lee la última **running-config** (`show config running`) y la importa con el mismo analizador que un fichero subido. Por SSH se acepta la salida en `set`, XML o el formato de llaves por defecto de PAN-OS. El inventario y el export SET salen de esa configuración, no del candidate. Las lecturas y guardados del inventario reutilizan esa copia. **Leer del equipo** vuelve a pedir la running-config más reciente. En Panorama elige el device-group o `shared` y el template cuya red quieres revisar. Si la lectura o el parseo fallan, el error dice qué formato se recibió o si la lectura quedó incompleta, sin mostrar la configuración, y aparece en Conexiones y en Inventario.
5. En **Cambios**, genera el CLI.
6. En **Revisión**: aplicar candidate, commit y, si es Panorama, push al device-group.

Hace falta un usuario con permiso de lectura y, para aplicar cambios, de configuración y commit.

## Uso con un fichero de configuración

1. En **Conexiones**, elige **Subir fichero**.
2. Selecciona o arrastra el fichero. El tipo (firewall o Panorama) se detecta solo; puedes forzarlo si el fichero es parcial.
3. Pulsa **Cargar fichero** y después **Ver inventario**.
4. En Panorama, cambia entre `shared` y los device-groups, entre `pre-rulebase` y `post-rulebase`, y elige el template de red.
5. En **Cambios**, genera el CLI y cópialo desde **Revisión**.

### Formatos admitidos

- **XML de PAN-OS** con raíz `<config>`, como `running-config.xml` (*Device/Panorama > Setup > Operations > Export named configuration snapshot*). También se acepta la respuesta de la API XML `<response><result><config>…`.
  - Firewall: objetos, zonas, reglas de seguridad y NAT de cada `vsys`, más la red del equipo (`devices/entry/network`).
  - Panorama: objetos y reglas `pre-rulebase` y `post-rulebase` de `shared` y de cada device-group. La red sale del template elegido (`template/entry/config`).
- **CLI en formato `set`**: salida de `show` en modo configuración tras `set cli config-output-format set`.

### Comportamiento en modo fichero

- El inventario y la generación de CLI son los mismos que por SSH.
- Aplicar, commit y push están desactivados en la interfaz y el backend los rechaza con `403`.
- El fichero se procesa en memoria. No se escribe en disco ni en los logs, y solo se conservan los campos del inventario; hashes, claves precompartidas, certificados y el resto de secretos se descartan.
- El CLI generado en este modo aparece en **Historial** mientras el fichero siga cargado y no se guarda en SQLite.
- Al cerrar el fichero, cargar otro, conectar por SSH o reiniciar la aplicación, se descarta. Solo hay una configuración activa a la vez.
- Se rechaza cualquier XML con `DOCTYPE` o `ENTITY` para evitar XXE y expansión de entidades.

### Limitaciones

- Cada contexto muestra solo lo definido en él, igual que por SSH. Un device-group no incluye los objetos heredados de `shared` ni de device-groups padre.
- En firewalls se omiten los objetos de `shared` y la política empujada desde Panorama, que no forma parte de `running-config.xml`.
- No se admiten ficheros comprimidos (`.tgz`, `.zip`), el formato de llaves de la CLI ni fragmentos XML sin `<config>`.

## Desarrollo local

```powershell
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements-dev.txt
$env:PYTHONPATH = "backend"
$env:MOCK_SSH = "true"
uvicorn app.main:app --reload --port 8080
```

Tests:

```powershell
pytest
```

## Inventario de red

Además de objetos y políticas, el inventario recoge lo necesario para revisar o migrar la red:

- **Zonas**: tipo (`layer3`, `layer2`, `virtual-wire`, `tap`, `tunnel`), interfaces, perfil de protección, log y User-ID.
- **Interfaces**: ethernet, aggregate-ethernet (con miembros), loopback, tunnel, vlan y subinterfaces. Modo, IP, zona, virtual router, perfil de gestión, MTU, enlace, comentario y pertenencia a un agregado.
- **Virtual routers**: interfaces, rutas estáticas (destino, next hop, interfaz, métrica, distancia administrativa) y resumen BGP/OSPF si existe.
- **IPSec**: gateways IKE (peer, interfaz/IP local, perfil crypto y tipo de autenticación), perfiles IKE/IPSec, túneles (interfaz, gateway, proxy IDs, monitor) e interfaces de túnel.
- **Perfiles de red**: gestión de interfaz, protección de zona, monitorización y perfiles SD-WAN.
- **SD-WAN**: perfil aplicado a ethernet o aggregate-ethernet, link tag, link type y ancho de banda de subida/bajada.

Por SSH se importa la running-config completa. En un firewall eso incluye `network` y las zonas del vsys. En Panorama la red vive en templates (`template/entry/config`); el selector **Template** del inventario elige cuál se muestra, igual que el device-group elige la política.

Si la autenticación IKE usa clave precompartida, el inventario guarda solo el tipo `pre-shared-key`. No se recogen claves, passwords, claves privadas, contenido de certificados, comunidades SNMP ni hashes.

## Borrador, edición y selección de export

El inventario se puede ajustar en un **borrador local de la sesión**. Esos cambios no se escriben en el firewall, en Panorama ni en el fichero original. Tampoco disparan aplicar, commit ni push. En modo fichero el original no se persiste ni se reescribe.

En las tablas de **Inventario** puedes:

- Renombrar zonas, objetos de dirección, grupos de direcciones, servicios y grupos de servicios.
- Cambiar el identificador de una interfaz (por ejemplo `ethernet1/1` a `ethernet1/2`).
- Editar la IP o el valor de un objeto de dirección, los miembros de un grupo y las interfaces de una zona.
- Guardar cada cambio con **Guardar** o con **Enter** en el campo. El objeto editado se marca **Modificado** y las filas dependientes **Actualizado por …**.
- **Deshacer último** revierte el último cambio del borrador en el contexto actual.

Al renombrar, el borrador actualiza las referencias: zonas en reglas y NAT; interfaces en zonas, virtual routers, rutas, BGP (`local-address interface`), NAT, IKE, IPSec, SD-WAN y subinterfaces; direcciones y grupos en miembros, reglas y NAT; servicios y grupos de servicios en miembros, reglas y NAT. En Panorama, el rename de zona se guarda en el template y se aplica a los inventarios que lo usan (incluido el export completo). Un rename de dirección o servicio en `shared` actualiza las referencias por nombre de los device-groups en el export completo. Si el nombre nuevo ya existe, el cambio se rechaza. Una interfaz no puede quedar en dos zonas. El campo de miembros no pisa el filtro de un grupo dinámico. Si un miembro no existe, o si el valor de una dirección coincide con una IP literal en rutas, IKE o NAT, aparece un aviso; esos literales no se reescriben.

Cada tabla tiene casillas para incluir o dejar fuera del SET: direcciones, grupos y servicios, reglas de seguridad, NAT, zonas, interfaces, virtual routers, rutas, BGP, OSPF, túneles IPSec, gateways IKE, interfaces de túnel, perfiles y SD-WAN. **Seleccionar sección** y **Quitar sección** marcan o desmarcan toda la tabla. Por defecto todo lo reconocido está seleccionado, así que el export no cambia hasta que desmarcas algo. Buscar o marcar casillas no tira los campos que estás editando y aún no has guardado.

**Exportar SET** usa el inventario ya editado y solo los elementos seleccionados. Si una regla, grupo, zona, VR, ruta, BGP, OSPF, IKE, IPSec o NAT seleccionado referencia un objeto o interfaz desmarcado, el export no inventa ese objeto: deja la referencia y muestra un aviso. Tras un guardado o un cambio de selección el panel SET se marca desactualizado hasta que vuelves a exportar.

**Leer del equipo** vuelve a pedir la running-config. El resto de lecturas y guardados del inventario usan la copia ya importada. Si hay borrador, se pide confirmación para descartarlo; al aceptar se descarta y se relée el equipo. **Cancelar** no recarga. Desconectar, cambiar de contexto o aplicar/commit/push también avisan si hay borrador; al aceptar, el inventario y el panel SET se refrescan sin el borrador. **Descartar borrador** vuelve al inventario original sin pedir de nuevo la running-config.

Los secretos siguen fuera del inventario y del export.

## Exportar SET para migrar

En **Inventario**, **Exportar SET** genera los comandos de la configuración cargada (sesión SSH o fichero), aplicando el borrador local y la selección. Puedes elegir:

- **Contexto actual**: el vsys, o en Panorama el `shared` o device-group seleccionado, más la red del template elegido.
- **Configuración completa**: en un firewall, todos los vsys; en Panorama, `shared`, todos los device-groups y el template seleccionado.

El panel muestra los comandos, los avisos, **Copiar** y **Descargar .txt**. El export no incluye secretos. Si un gateway IKE usa clave precompartida, aparece una línea `# PENDIENTE:` y un aviso para sustituir el marcador.

Orden de aplicación:

1. Tags, si se recogieron
2. Objetos de dirección y grupos
3. Servicios y grupos de servicios
4. Perfiles de red (gestión de interfaz, protección de zona, crypto IKE/IPSec, monitor, SD-WAN)
5. Interfaces (ethernet, agregados, loopback, túnel, VLAN y subinterfaces)
6. Zonas
7. Virtual routers, rutas estáticas, BGP y OSPF
8. Gateways IKE
9. Túneles IPSec
10. Ajustes SD-WAN de interfaz
11. Reglas de seguridad (pre/post o rulebase local) y NAT, en su orden original

Los prefijos son los mismos que usa el generador de CLI: `vsys vsysX` solo en firewalls multi-vsys, `shared` o `device-group X` en Panorama, y `template X config ...` para la red de Panorama.

Por SSH y con un fichero el export se regenera a partir de la configuración importada (running-config o fichero) y del borrador local si lo hay. Los secretos no se incluyen. La running-config leída por SSH se procesa en memoria y no se escribe en disco ni en los logs.

### Aplicar el export en otro firewall

1. En el equipo destino: `set cli config-output-format set`
2. Entra en modo configuración (`configure`)
3. Pega los comandos exportados
4. Completa las líneas `# PENDIENTE:` (claves precompartidas y cualquier otro secreto)
5. Revisa el candidate (`show` / `validate`) y haz commit cuando el resultado sea el esperado

No pegues el export en un equipo de producción sin revisar interfaces, rutas y reglas.

## Fuera de esta versión

- API XML/REST de PAN-OS
- HA
- Cambios masivos a muchos firewalls a la vez
- Commit automático sin confirmación
- Escribir el borrador de inventario en el equipo de origen o en el fichero cargado
- Editar en el borrador campos distintos de los nombres, IDs de interfaz, IP o valor de dirección, miembros de grupo e interfaces de zona
