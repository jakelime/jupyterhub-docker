# Configuration file for JupyterHub 6.3.x.

import logging
import os
import sys
from pathlib import Path

# Ensure sibling modules (env_authenticator.py) are importable regardless of cwd.
_CONFIG_DIR = str(Path(__file__).resolve().parent)
if _CONFIG_DIR not in sys.path:
    sys.path.insert(0, _CONFIG_DIR)

from env_authenticator import (
    USERNAME_PATTERN,
    EnvAuthenticator,
    load_user_emails,
    load_users,
    parse_admin_users,
    validate_provisioned_emails,
)

log = logging.getLogger("jupyterhub.config")

JUPYTERHUB_PORT = int(os.getenv("JUPYTERHUB_PORT", "28002"))
JUPYTERHUB_UI_PORT = int(os.getenv("JUPYTERHUB_UI_PORT", "28001"))
APPPREFIX_JUPYTERHUB = os.getenv("APPPREFIX_JUPYTERHUB", "jupyterhub").strip("/")
BASE_URL = f"/{APPPREFIX_JUPYTERHUB}" if APPPREFIX_JUPYTERHUB else "/"

DOCKER_NETWORK_NAME = os.getenv("DOCKER_NETWORK_NAME", "jfc_net")
DOCKER_SPAWNER_IMAGE = os.getenv(
    "DOCKER_SPAWNER_IMAGE", "quay.io/jupyter/base-notebook:x86_64-python-3.14.11"
)
DOCKER_SPAWNER_PULL_POLICY = os.getenv("DOCKER_SPAWNER_PULL_POLICY", "ifnotpresent")

USERS = load_users(
    raw_env=os.getenv("JUPYTERHUB_USERS", ""),
    users_file=os.getenv("JUPYTERHUB_USERS_FILE") or None,
)
USER_EMAILS = load_user_emails(
    raw_env=os.getenv("JUPYTERHUB_USER_EMAILS", ""),
    users_env=os.getenv("JUPYTERHUB_USERS", ""),
    users_file=os.getenv("JUPYTERHUB_USERS_FILE") or None,
)
validate_provisioned_emails(USERS, USER_EMAILS)
ADMIN_USERS = parse_admin_users(os.getenv("ADMIN_USERS", ""))

if not USERS:
    log.warning(
        "No JupyterHub users configured in JUPYTERHUB_USERS or JUPYTERHUB_USERS_FILE; "
        "no one will be able to log in until accounts are declared."
    )

missing_admins = sorted(ADMIN_USERS - set(USERS))
if missing_admins:
    log.warning(
        "ADMIN_USERS contains account(s) not declared in JUPYTERHUB_USERS: %s",
        ", ".join(missing_admins),
    )

c = get_config()  # noqa: F821

# --- Network & URL Configuration ---
# Reverse proxy (nginx) forwards /<APPPREFIX_JUPYTERHUB>/ intact to this bind_url.
c.JupyterHub.bind_url = f"http://0.0.0.0:{JUPYTERHUB_UI_PORT}{BASE_URL}"

public_url = os.getenv("JUPYTERHUB_PUBLIC_URL", "").strip()
if public_url:
    c.JupyterHub.public_url = public_url

# Hub internal API listener and address reachable by spawned containers and services.
c.JupyterHub.hub_ip = "0.0.0.0"
c.JupyterHub.hub_port = JUPYTERHUB_PORT
c.JupyterHub.hub_connect_ip = os.getenv("JUPYTERHUB_HUB_CONNECT_IP", "jupyterhub")

# --- Data & Secret Persistence ---
# SQLite lives on dbdata/jupyterhub (mounted at /dbdata) so backup tooling quiesces it.
dbdata_dir = Path(os.getenv("DBDATA", "/dbdata"))
dbdata_dir.mkdir(parents=True, exist_ok=True)
sqlite_path = dbdata_dir / "jupyterhub.sqlite"
c.JupyterHub.db_url = f"sqlite:///{sqlite_path}"

# Persist cookie secret and JupyterHub 6.3 OIDC token-signing keys across container recreates.
appdata_dir = Path(os.getenv("APPDATA", "/appdata"))
appdata_dir.mkdir(parents=True, exist_ok=True)
c.JupyterHub.cookie_secret_file = str(appdata_dir / "jupyterhub_cookie_secret")
c.JupyterHub.token_signing_keys_dir = str(appdata_dir / "jupyterhub_token_keys")

# --- Authentication (Declarative .env / file-backed + SQLite self-service password change) ---
c.JupyterHub.authenticator_class = EnvAuthenticator
c.JupyterHub.template_paths = [str(Path(_CONFIG_DIR) / "templates")]
c.EnvAuthenticator.users = USERS
c.EnvAuthenticator.user_emails = USER_EMAILS
c.EnvAuthenticator.password_db_path = str(sqlite_path)
c.EnvAuthenticator.minimum_password_length = int(
    os.getenv("JUPYTERHUB_MIN_PASSWORD_LENGTH", "8")
)
c.EnvAuthenticator.enable_signup = os.getenv(
    "JUPYTERHUB_ENABLE_SIGNUP", "true"
).lower() in {"1", "true", "yes", "on"}
c.EnvAuthenticator.allowed_failed_logins = int(
    os.getenv("JUPYTERHUB_ALLOWED_FAILED_LOGINS", "5")
)
c.EnvAuthenticator.lockout_seconds = int(
    os.getenv("JUPYTERHUB_LOCKOUT_SECONDS", "600")
)
c.EnvAuthenticator.password_reset_delivery = os.getenv(
    "JUPYTERHUB_PASSWORD_RESET_DELIVERY", "disabled"
).lower()
c.EnvAuthenticator.password_reset_public_url = public_url
c.EnvAuthenticator.password_reset_lifetime_seconds = int(
    os.getenv("JUPYTERHUB_PASSWORD_RESET_LIFETIME_SECONDS", "7200")
)
c.EnvAuthenticator.password_reset_max_attempts = int(
    os.getenv("JUPYTERHUB_PASSWORD_RESET_MAX_ATTEMPTS", "5")
)
c.EnvAuthenticator.password_reset_request_cooldown_seconds = int(
    os.getenv("JUPYTERHUB_PASSWORD_RESET_REQUEST_COOLDOWN_SECONDS", "60")
)
c.EnvAuthenticator.smtp_host = os.getenv("JUPYTERHUB_SMTP_HOST", "")
c.EnvAuthenticator.smtp_port = int(os.getenv("JUPYTERHUB_SMTP_PORT", "587"))
c.EnvAuthenticator.smtp_username = os.getenv("JUPYTERHUB_SMTP_USERNAME", "")
c.EnvAuthenticator.smtp_password = os.getenv("JUPYTERHUB_SMTP_PASSWORD", "")
c.EnvAuthenticator.smtp_sender = os.getenv(
    "JUPYTERHUB_SMTP_SENDER", "jupyterhub@stengg.com"
)
c.EnvAuthenticator.smtp_use_ssl = os.getenv(
    "JUPYTERHUB_SMTP_USE_SSL", "false"
).lower() in {"1", "true", "yes", "on"}
c.EnvAuthenticator.smtp_use_tls = os.getenv(
    "JUPYTERHUB_SMTP_USE_TLS", "true"
).lower() in {"1", "true", "yes", "on"}
c.EnvAuthenticator.reset_api_url = os.getenv("JUPYTERHUB_RESET_API_URL", "")
c.EnvAuthenticator.reset_api_token = os.getenv("JUPYTERHUB_RESET_API_TOKEN", "")
c.Authenticator.allow_all = False
c.Authenticator.allowed_users = set(USERS)
c.Authenticator.admin_users = ADMIN_USERS & set(USERS)
c.Authenticator.username_pattern = USERNAME_PATTERN

# --- Spawner (Docker) ---
c.JupyterHub.spawner_class = "dockerspawner.DockerSpawner"
c.DockerSpawner.network_name = DOCKER_NETWORK_NAME
c.DockerSpawner.use_internal_ip = True

# Container settings
c.DockerSpawner.image = DOCKER_SPAWNER_IMAGE
c.DockerSpawner.pull_policy = DOCKER_SPAWNER_PULL_POLICY
c.DockerSpawner.remove = True  # Delete container when server stops
c.Spawner.mem_limit = os.getenv("JUPYTERHUB_MEM_LIMIT", "2G")
c.Spawner.cpu_limit = float(os.getenv("JUPYTERHUB_CPU_LIMIT", "2"))
c.DockerSpawner.extra_host_config = {
    "pids_limit": int(os.getenv("JUPYTERHUB_PIDS_LIMIT", "256")),
}

# --- User Persistence ---
# Map a named volume so users keep their files across container restarts.
notebook_dir = os.getenv("NOTEBOOK_DIR") or "/home/jovyan/work"
c.DockerSpawner.notebook_dir = notebook_dir
c.DockerSpawner.volumes = {"jupyterhub-user-{username}": notebook_dir}

# --- Resource Management & Idle Culling ---
c.JupyterHub.shutdown_on_logout = True
c.JupyterHub.cleanup_servers = False  # Keep running notebooks alive across Hub restarts
c.JupyterHub.active_server_limit = int(
    os.getenv("JUPYTERHUB_ACTIVE_SERVER_LIMIT", "10")
)
c.JupyterHub.named_server_limit_per_user = int(
    os.getenv("JUPYTERHUB_NAMED_SERVER_LIMIT_PER_USER", "2")
)

idle_timeout = int(os.getenv("JUPYTERHUB_IDLE_TIMEOUT", "3600"))
if idle_timeout > 0:
    c.JupyterHub.load_roles = [
        {
            "name": "jupyterhub-idle-culler-role",
            "scopes": [
                "list:users",
                "read:users:activity",
                "read:servers",
                "delete:servers",
            ],
            "services": ["jupyterhub-idle-culler-service"],
        }
    ]
    c.JupyterHub.services = [
        {
            "name": "jupyterhub-idle-culler-service",
            "command": [
                sys.executable,
                "-m",
                "jupyterhub_idle_culler",
                f"--timeout={idle_timeout}",
            ],
        }
    ]
