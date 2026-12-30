# Palo Alto Console

Herramienta web para conectarse por SSH a firewalls PAN-OS y a Panorama, leer objetos, políticas de seguridad y NAT, y generar o aplicar cambios de configuración.

## Qué hace

- Guarda perfiles de firewall o Panorama (sin password).
- Abre sesión SSH y lee inventario: direcciones, grupos, servicios, reglas de seguridad y NAT.
- En Panorama trabaja sobre `shared` o un device-group, con `pre-rulebase` o `post-rulebase`.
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
4. Lee el inventario.
5. En **Cambios**, genera el CLI.
6. En **Revisión**: aplicar candidate, commit y, si es Panorama, push al device-group.

Hace falta un usuario con permiso de lectura y, para aplicar cambios, de configuración y commit.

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

## Fuera de esta versión

- API XML/REST de PAN-OS
- Routing, VPN, HA, templates
- Cambios masivos a muchos firewalls a la vez
- Commit automático sin confirmación
