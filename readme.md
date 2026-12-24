# JupyterHub via Docker (6.3.x)

Launch a JupyterHub 6.3.x instance with `DockerSpawner`, SQLite persistence, idle culling, and declarative `.env`-driven user accounts (`EnvAuthenticator`).

## User Management (`EnvAuthenticator`)

Accounts are declared in `.env.docker` (or an optional JSON file under `/mounted-secrets`) and take effect automatically on `docker compose up -d` — no manual signup or UI approval is required.

1. Generate an `scrypt` password hash (uses Python 3.14 stdlib only; no `$` characters so it is safe in `.env` and Docker Compose):

   ```bash
   uv run python src-jupyterhub/env_authenticator.py hash-password --username jfroot
   ```

2. Add the generated `username:scrypt:...` entries to `src-jupyterhub/.env.docker`:

   ```dotenv
   JUPYTERHUB_USERS="jfroot:scrypt:16384:8:1:...,jakelim:scrypt:16384:8:1:..."
   ADMIN_USERS="jfroot,jakelim"
   ```

   Alternatively, place a `{"username": "scrypt:..."}` JSON object in `secrets/jupyterhub_users.json` and set `JUPYTERHUB_USERS_FILE="/mounted-secrets/jupyterhub_users.json"`.

3. Apply changes:

   ```bash
   docker compose up -d --build jupyterhub
   ```

   Removing a user from `JUPYTERHUB_USERS` and recreating the container immediately revokes their login access.

## Persistence Layout

- `/dbdata/jupyterhub.sqlite` (`dbdata` volume, subpath `jupyterhub`): JupyterHub SQLite database (auto-migrated on startup by JupyterHub 6.2+).
- `/appdata/jupyterhub_cookie_secret` & `/appdata/jupyterhub_token_keys` (`appdata` volume, subpath `jupyterhub`): cookie secret and JupyterHub 6.3 OIDC signing keys.
- `jupyterhub-user-{username}` Docker volumes: per-user notebook working directories (`/home/jovyan/work`).

## Airgapped Single-User Image

Set `DOCKER_SPAWNER_IMAGE` in the root `.env` (see root `.env.example`) to the tag of your manually loaded single-user image. Ensure the `jupyterhub` package inside that image matches Hub version `6.3.0` (see `resources/Dockerfile.user`).
