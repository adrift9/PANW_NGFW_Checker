# Palo Alto Console

Herramienta web para conectarse por SSH a firewalls PAN-OS y a Panorama, leer objetos, políticas de seguridad y NAT, y generar o aplicar cambios de configuración. También puede cargar la configuración desde un fichero exportado, sin conexión al equipo.

## Qué hace

- Guarda perfiles de firewall o Panorama (sin password).
- Dos formas de cargar la configuración: sesión SSH o subida de un fichero (XML o comandos `set`).
- Lee inventario: direcciones, grupos, servicios, reglas de seguridad y NAT.
- También lee la red: zonas, interfaces, virtual routers, IPSec, perfiles de red y SD-WAN.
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

## Variables

| Variable | Uso |
| --- | --- |
| `APP_PASSWORD` | Si tiene valor, la UI pide login. Vacío = sin login, solo laboratorio. |
| `MOCK_SSH` | `true` simula un firewall y un Panorama en memoria, sin SSH real. |
| `DATABASE_PATH` | SQLite de perfiles e historial. |
| `APP_PORT` | Puerto publicado, por defecto `8080`. |
| `MAX_CONFIG_UPLOAD_MB` | Tamaño máximo del fichero de configuración, por defecto `20` MB. |

Para una demo sin equipo real:

```powershell
# en .env
MOCK_SSH=true
```

Luego crea un perfil cualquiera, conecta con cualquier password no vacío y pulsa **Leer del equipo**. Si el host contiene `pano`, el mock responde como Panorama.

## Uso real por SSH

1. Deja `MOCK_SSH=false`.
2. Crea un perfil con la IP de management, usuario y tipo (firewall o Panorama).
3. Conecta con el password SSH. No se guarda.
4. Lee el inventario. En Panorama elige el device-group o `shared` y el template cuya red quieres revisar.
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

Por SSH, en un firewall se lee `show network …` y `show zone`. En Panorama la red vive en templates: `show template <nombre> config network …` y `show template <nombre> config vsys vsys1 zone …`. El selector **Template** del inventario elige cuál se muestra, igual que el device-group elige la política.

Si la autenticación IKE usa clave precompartida, el inventario guarda solo el tipo `pre-shared-key`. No se recogen claves, passwords, claves privadas, contenido de certificados, comunidades SNMP ni hashes.

## Fuera de esta versión

- API XML/REST de PAN-OS
- HA
- Cambios masivos a muchos firewalls a la vez
- Commit automático sin confirmación
