"""Focused unit tests for env_authenticator."""

import asyncio
import importlib
import json
import logging
import runpy
import sys
import types
from pathlib import Path

import pytest

SRC_DIR = Path(__file__).resolve().parent.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import env_authenticator


def test_hash_and_verify_scrypt_password() -> None:
    hashed = env_authenticator.hash_password("correct-horse-battery-staple", n=1024)
    assert env_authenticator.is_hashed_password(hashed)
    assert "$" not in hashed
    assert env_authenticator.verify_password("correct-horse-battery-staple", hashed)
    assert not env_authenticator.verify_password("wrong-password", hashed)
    assert not env_authenticator.verify_password("", hashed)


def test_verify_malformed_scrypt_hash_returns_false() -> None:
    assert not env_authenticator.verify_password("pw", "scrypt:bad:format")
    assert not env_authenticator.verify_password("pw", "scrypt:3:8:1:00:00")  # n not power of 2
    assert not env_authenticator.verify_password("pw", "scrypt:1024:8:1:zz:00")


def test_verify_plaintext_fallback() -> None:
    assert not env_authenticator.is_hashed_password("plain-secret")
    assert env_authenticator.verify_password("plain-secret", "plain-secret")
    assert not env_authenticator.verify_password("other", "plain-secret")


def test_parse_users_env_pairs_and_json() -> None:
    h1 = env_authenticator.hash_password("pw1", n=1024)
    h2 = env_authenticator.hash_password("pw2", n=1024)

    pairs = env_authenticator.parse_users_env(f" Alice:{h1}, bob:{h2} \n")
    assert pairs == {"alice": h1, "bob": h2}

    as_json = env_authenticator.parse_users_env(json.dumps({"Alice": h1, "bob": "p:with:colon"}))
    assert as_json == {"alice": h1, "bob": "p:with:colon"}


def test_parse_users_env_rejects_invalid_entries() -> None:
    with pytest.raises(ValueError, match="expected 'username:password_or_hash'"):
        env_authenticator.parse_users_env("alice_without_colon")

    with pytest.raises(ValueError, match="Invalid JupyterHub username"):
        env_authenticator.parse_users_env("bad/user:secret")

    with pytest.raises(ValueError, match="Empty password"):
        env_authenticator.parse_users_env("alice:")

    with pytest.raises(ValueError, match="Duplicate username"):
        env_authenticator.parse_users_env("Alice:secret1,alice:secret2")

    with pytest.raises(ValueError, match="Duplicate username"):
        env_authenticator.parse_users_env(json.dumps({"Alice": "s1", "alice": "s2"}))


def test_load_users_file_overrides_env(tmp_path: Path) -> None:
    users_file = tmp_path / "users.json"
    users_file.write_text(
        json.dumps({"alice": "override-secret", "charlie": "file-only"}),
        encoding="utf-8",
    )

    loaded = env_authenticator.load_users(
        raw_env="alice:env-secret,bob:bob-secret",
        users_file=users_file,
    )
    assert loaded == {
        "alice": "override-secret",
        "bob": "bob-secret",
        "charlie": "file-only",
    }

    with pytest.raises(FileNotFoundError):
        env_authenticator.load_users(users_file=tmp_path / "missing.json")


def test_parse_admin_users() -> None:
    assert env_authenticator.parse_admin_users(" JfRoot , jakelim , ") == {"jfroot", "jakelim"}
    assert env_authenticator.parse_admin_users("") == set()
    with pytest.raises(ValueError, match="Invalid ADMIN_USERS"):
        env_authenticator.parse_admin_users("good,bad user")


def test_login_rate_limiter_locks_and_expires() -> None:
    limiter = env_authenticator.LoginRateLimiter(max_failures=2, lockout_seconds=60)
    assert not limiter.is_locked("alice", now=100.0)
    limiter.record_failure("alice", now=100.0)
    assert not limiter.is_locked("alice", now=101.0)
    limiter.record_failure("alice", now=102.0)
    assert limiter.is_locked("alice", now=130.0)
    assert not limiter.is_locked("alice", now=162.0)

    limiter.record_failure("bob", now=200.0)
    limiter.record_failure("bob", now=201.0)
    assert limiter.is_locked("bob", now=202.0)
    limiter.reset("bob")
    assert not limiter.is_locked("bob", now=202.0)


def test_cli_hash_password_stdin(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(readline=lambda: "s3cr3t!\n"))
    rc = env_authenticator.main(["hash-password", "--username", "Alice", "--password-stdin"])
    assert rc == 0
    out = capsys.readouterr().out.strip()
    username, hashed = out.split(":", 1)
    assert username == "alice"
    assert env_authenticator.verify_password("s3cr3t!", hashed)


def _install_jupyterhub_stubs(monkeypatch: pytest.MonkeyPatch):
    """Install minimal jupyterhub/traitlets/tornado stubs and reload env_authenticator."""

    class _FakeAuthenticator:
        def __init__(self, **kwargs) -> None:
            self.log = logging.getLogger("test.env_authenticator")
            self.users = {}
            self.password_db_path = ""
            self.minimum_password_length = 8
            self.allowed_failed_logins = 5
            self.lockout_seconds = 600
            for k, v in kwargs.items():
                setattr(self, k, v)

        def normalize_username(self, username: str) -> str:
            return username.lower()

        def get_handlers(self, app):
            return [("/login", object)]

    class _FakeBaseHandler:
        pass

    class _FakeHTTPError(Exception):
        def __init__(self, status_code: int) -> None:
            super().__init__(f"HTTP {status_code}")
            self.status_code = status_code

    fake_jh = types.ModuleType("jupyterhub")
    fake_auth = types.ModuleType("jupyterhub.auth")
    fake_auth.Authenticator = _FakeAuthenticator  # type: ignore[attr-defined]
    fake_handlers = types.ModuleType("jupyterhub.handlers")
    fake_handlers.BaseHandler = _FakeBaseHandler  # type: ignore[attr-defined]
    fake_tornado = types.ModuleType("tornado")
    fake_tornado_web = types.ModuleType("tornado.web")
    fake_tornado_web.authenticated = lambda fn: fn  # type: ignore[attr-defined]
    fake_tornado_web.HTTPError = _FakeHTTPError  # type: ignore[attr-defined]
    fake_tornado.web = fake_tornado_web  # type: ignore[attr-defined]
    fake_traitlets = types.ModuleType("traitlets")
    fake_traitlets.Dict = lambda *a, **kw: {}  # type: ignore[attr-defined]
    fake_traitlets.Integer = lambda default=0, **kw: default  # type: ignore[attr-defined]
    fake_traitlets.Unicode = lambda default="", **kw: default  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "jupyterhub", fake_jh)
    monkeypatch.setitem(sys.modules, "jupyterhub.auth", fake_auth)
    monkeypatch.setitem(sys.modules, "jupyterhub.handlers", fake_handlers)
    monkeypatch.setitem(sys.modules, "tornado", fake_tornado)
    monkeypatch.setitem(sys.modules, "tornado.web", fake_tornado_web)
    monkeypatch.setitem(sys.modules, "traitlets", fake_traitlets)

    return importlib.reload(env_authenticator)


def test_password_store_override_and_reconcile(tmp_path: Path) -> None:
    db_file = tmp_path / "jupyterhub.sqlite"
    store = env_authenticator.PasswordStore(db_file)
    seed_v1 = env_authenticator.hash_password("initial-v1", n=1024)
    seed_v2 = env_authenticator.hash_password("admin-reset-v2", n=1024)
    user_pw = env_authenticator.hash_password("user-chosen-pw", n=1024)

    assert store.get_override("alice", seed_v1) is None

    store.set_password("alice", user_pw, seed_v1)
    assert store.get_override("alice", seed_v1) == user_pw
    # If .env secret changed, get_override ignores stale override
    assert store.get_override("alice", seed_v2) is None

    # Reconciling with unchanged .env keeps the override
    assert store.reconcile({"alice": seed_v1}) == []
    assert store.get_override("alice", seed_v1) == user_pw

    # Reconciling with empty env does NOT wipe overrides
    assert store.reconcile({}) == []
    assert store.get_override("alice", seed_v1) == user_pw

    # Reconciling with rotated .env clears the stale override
    assert store.reconcile({"alice": seed_v2}) == ["alice"]
    assert store.get_override("alice", seed_v1) is None
    assert not store.clear_password("alice")


def test_env_authenticator_authenticate_flow(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise EnvAuthenticator.authenticate with minimal jupyterhub/traitlets stubs."""
    reloaded = _install_jupyterhub_stubs(monkeypatch)
    try:
        alice_hash = reloaded.hash_password("good-pass", n=1024)
        auth = reloaded.EnvAuthenticator(
            users={"Alice": alice_hash},
            allowed_failed_logins=2,
            lockout_seconds=600,
        )

        # Password change route is not registered when password_db_path is empty
        assert [path for path, _ in auth.get_handlers(None)] == ["/login"]

        # Valid login normalizes username
        assert (
            asyncio.run(auth.authenticate(None, {"username": " Alice ", "password": "good-pass"}))
            == "alice"
        )
        # Unknown user returns None
        assert (
            asyncio.run(auth.authenticate(None, {"username": "ghost", "password": "good-pass"}))
            is None
        )
        # Repeated wrong passwords trigger lockout even if correct password supplied afterwards
        assert (
            asyncio.run(auth.authenticate(None, {"username": "alice", "password": "bad"})) is None
        )
        assert (
            asyncio.run(auth.authenticate(None, {"username": "alice", "password": "bad"})) is None
        )
        assert (
            asyncio.run(auth.authenticate(None, {"username": "alice", "password": "good-pass"}))
            is None
        )
    finally:
        monkeypatch.undo()
        importlib.reload(env_authenticator)


def test_env_authenticator_self_service_password_change(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """End-to-end password change, persistence across restart, and admin .env reset."""
    reloaded = _install_jupyterhub_stubs(monkeypatch)
    db_file = tmp_path / "jupyterhub.sqlite"
    try:
        initial_hash = reloaded.hash_password("initial-pass", n=1024)
        auth = reloaded.EnvAuthenticator(
            users={"alice": initial_hash},
            password_db_path=str(db_file),
            minimum_password_length=8,
            allowed_failed_logins=3,
            lockout_seconds=600,
        )

        assert [path for path, _ in auth.get_handlers(None)] == ["/login", "/change-password"]

        # Validation failures
        ok, msg = auth.change_password("alice", "wrong-pass", "new-secret-1", "new-secret-1")
        assert not ok
        assert "Current password is incorrect" in msg

        ok, msg = auth.change_password("alice", "initial-pass", "short", "short")
        assert not ok
        assert "at least 8 characters" in msg

        ok, msg = auth.change_password("alice", "initial-pass", "new-secret-1", "mismatch-1")
        assert not ok
        assert "do not match" in msg

        ok, msg = auth.change_password("alice", "initial-pass", "initial-pass", "initial-pass")
        assert not ok
        assert "different" in msg

        # Successful change
        ok, msg = auth.change_password("alice", "initial-pass", "new-secret-1", "new-secret-1")
        assert ok
        assert "updated" in msg

        # Old password rejected, new password accepted
        assert (
            asyncio.run(auth.authenticate(None, {"username": "alice", "password": "initial-pass"}))
            is None
        )
        assert (
            asyncio.run(auth.authenticate(None, {"username": "alice", "password": "new-secret-1"}))
            == "alice"
        )

        # Simulate container restart with unchanged .env -> user-changed password persists
        auth_restarted = reloaded.EnvAuthenticator(
            users={"alice": initial_hash},
            password_db_path=str(db_file),
        )
        assert (
            asyncio.run(
                auth_restarted.authenticate(
                    None, {"username": "alice", "password": "new-secret-1"}
                )
            )
            == "alice"
        )

        # Simulate admin rotating alice's password in .env -> override cleared on startup
        admin_reset_hash = reloaded.hash_password("admin-reset-pw", n=1024)
        auth_after_reset = reloaded.EnvAuthenticator(
            users={"alice": admin_reset_hash},
            password_db_path=str(db_file),
        )
        assert (
            asyncio.run(
                auth_after_reset.authenticate(
                    None, {"username": "alice", "password": "new-secret-1"}
                )
            )
            is None
        )
        assert (
            asyncio.run(
                auth_after_reset.authenticate(
                    None, {"username": "alice", "password": "admin-reset-pw"}
                )
            )
            == "alice"
        )
    finally:
        monkeypatch.undo()
        importlib.reload(env_authenticator)


def test_change_password_handler_get_and_post(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Verify ChangePasswordHandler renders form on GET and processes POST updates."""
    reloaded = _install_jupyterhub_stubs(monkeypatch)
    db_file = tmp_path / "jupyterhub.sqlite"
    try:
        initial_hash = reloaded.hash_password("initial-pass", n=1024)
        auth = reloaded.EnvAuthenticator(
            users={"alice": initial_hash},
            password_db_path=str(db_file),
            minimum_password_length=8,
        )

        rendered: list[tuple[str, dict]] = []
        finished: list[str] = []
        post_body = {
            "current_password": "initial-pass",
            "new_password": "updated-password-1",
            "confirm_password": "updated-password-1",
        }

        handler = reloaded.ChangePasswordHandler()
        handler.current_user = types.SimpleNamespace(name="alice")
        handler.authenticator = auth

        async def _render_template(name: str, **kwargs) -> str:
            rendered.append((name, kwargs))
            return f"rendered:{name}:{kwargs.get('alert')}"

        handler.render_template = _render_template
        handler.finish = finished.append
        handler.get_body_argument = lambda key, default="", strip=False: post_body.get(key, default)

        asyncio.run(handler.get())
        assert rendered[-1][0] == "change-password.html"
        assert rendered[-1][1]["user_name"] == "alice"
        assert rendered[-1][1]["result_message"] is None

        asyncio.run(handler.post())
        assert rendered[-1][1]["alert"] == "alert-success"
        assert finished[-1] == "rendered:change-password.html:alert-success"
        assert (
            asyncio.run(
                auth.authenticate(None, {"username": "alice", "password": "updated-password-1"})
            )
            == "alice"
        )
    finally:
        monkeypatch.undo()
        importlib.reload(env_authenticator)


def test_jupyterhub_config_executes_cleanly(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Execute jupyterhub_config.py with a stub Config object to validate all traits."""

    class _AttrDict(dict):
        def __getattr__(self, name: str):
            if name not in self:
                self[name] = _AttrDict()
            return self[name]

        def __setattr__(self, name: str, value) -> None:
            self[name] = value

    reloaded = _install_jupyterhub_stubs(monkeypatch)
    appdata = tmp_path / "appdata"
    dbdata = tmp_path / "dbdata"
    pw_hash = reloaded.hash_password("pw", n=1024)

    monkeypatch.setenv("JUPYTERHUB_PORT", "28002")
    monkeypatch.setenv("JUPYTERHUB_UI_PORT", "28001")
    monkeypatch.setenv("APPPREFIX_JUPYTERHUB", "jupyterhub")
    monkeypatch.setenv("DOCKER_NETWORK_NAME", "jfc_net")
    monkeypatch.setenv("DOCKER_SPAWNER_IMAGE", "registry.local:34000/jupyterhub_datascience:latest")
    monkeypatch.setenv("APPDATA", str(appdata))
    monkeypatch.setenv("DBDATA", str(dbdata))
    monkeypatch.setenv("JUPYTERHUB_USERS", f"jfroot:{pw_hash},alice:{pw_hash}")
    monkeypatch.setenv("ADMIN_USERS", "jfroot,unlisted_admin")

    cfg = _AttrDict()
    config_path = SRC_DIR / "jupyterhub_config.py"
    try:
        runpy.run_path(str(config_path), init_globals={"get_config": lambda: cfg})
    finally:
        monkeypatch.undo()
        importlib.reload(env_authenticator)

    assert cfg.JupyterHub.bind_url == "http://0.0.0.0:28001/jupyterhub"
    assert cfg.JupyterHub.hub_ip == "0.0.0.0"
    assert cfg.JupyterHub.hub_port == 28002
    assert cfg.JupyterHub.hub_connect_ip == "jupyterhub"
    assert cfg.JupyterHub.db_url == f"sqlite:///{dbdata}/jupyterhub.sqlite"
    assert cfg.JupyterHub.cookie_secret_file == str(appdata / "jupyterhub_cookie_secret")
    assert cfg.JupyterHub.token_signing_keys_dir == str(appdata / "jupyterhub_token_keys")
    assert cfg.JupyterHub.template_paths == [str(SRC_DIR / "templates")]
    assert cfg.JupyterHub.cleanup_servers is False
    assert cfg.EnvAuthenticator.password_db_path == str(dbdata / "jupyterhub.sqlite")
    assert cfg.EnvAuthenticator.minimum_password_length == 8
    assert cfg.Authenticator.allow_all is False
    assert cfg.Authenticator.allowed_users == {"jfroot", "alice"}
    assert cfg.Authenticator.admin_users == {"jfroot"}
    assert cfg.DockerSpawner.image == "registry.local:34000/jupyterhub_datascience:latest"
    assert cfg.DockerSpawner.network_name == "jfc_net"
    assert cfg.Spawner.mem_limit == "2G"
    assert cfg.Spawner.cpu_limit == 2.0
    assert cfg.JupyterHub.load_roles[0]["services"] == ["jupyterhub-idle-culler-service"]
    assert cfg.JupyterHub.services[0]["name"] == "jupyterhub-idle-culler-service"
