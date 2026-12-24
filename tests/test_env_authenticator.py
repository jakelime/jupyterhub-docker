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


def test_env_authenticator_authenticate_flow(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise EnvAuthenticator.authenticate with minimal jupyterhub/traitlets stubs."""

    class _FakeAuthenticator:
        def __init__(self, **kwargs) -> None:
            self.log = logging.getLogger("test.env_authenticator")
            for k, v in kwargs.items():
                setattr(self, k, v)

        def normalize_username(self, username: str) -> str:
            return username.lower()

    fake_jh = types.ModuleType("jupyterhub")
    fake_auth = types.ModuleType("jupyterhub.auth")
    fake_auth.Authenticator = _FakeAuthenticator  # type: ignore[attr-defined]
    fake_traitlets = types.ModuleType("traitlets")
    fake_traitlets.Dict = lambda *a, **kw: {}  # type: ignore[attr-defined]
    fake_traitlets.Integer = lambda default=0, **kw: default  # type: ignore[attr-defined]
    fake_traitlets.Unicode = lambda default="", **kw: default  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "jupyterhub", fake_jh)
    monkeypatch.setitem(sys.modules, "jupyterhub.auth", fake_auth)
    monkeypatch.setitem(sys.modules, "traitlets", fake_traitlets)

    reloaded = importlib.reload(env_authenticator)
    try:
        alice_hash = reloaded.hash_password("good-pass", n=1024)
        auth = reloaded.EnvAuthenticator(
            users={"Alice": alice_hash},
            allowed_failed_logins=2,
            lockout_seconds=600,
        )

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

    class _FakeAuthenticator:
        pass

    fake_jh = types.ModuleType("jupyterhub")
    fake_auth = types.ModuleType("jupyterhub.auth")
    fake_auth.Authenticator = _FakeAuthenticator  # type: ignore[attr-defined]
    fake_traitlets = types.ModuleType("traitlets")
    fake_traitlets.Dict = lambda *a, **kw: {}  # type: ignore[attr-defined]
    fake_traitlets.Integer = lambda default=0, **kw: default  # type: ignore[attr-defined]
    fake_traitlets.Unicode = lambda default="", **kw: default  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "jupyterhub", fake_jh)
    monkeypatch.setitem(sys.modules, "jupyterhub.auth", fake_auth)
    monkeypatch.setitem(sys.modules, "traitlets", fake_traitlets)

    reloaded = importlib.reload(env_authenticator)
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
    assert cfg.JupyterHub.cleanup_servers is False
    assert cfg.Authenticator.allow_all is False
    assert cfg.Authenticator.allowed_users == {"jfroot", "alice"}
    assert cfg.Authenticator.admin_users == {"jfroot"}
    assert cfg.DockerSpawner.image == "registry.local:34000/jupyterhub_datascience:latest"
    assert cfg.DockerSpawner.network_name == "jfc_net"
    assert cfg.Spawner.mem_limit == "2G"
    assert cfg.Spawner.cpu_limit == 2.0
    assert cfg.JupyterHub.load_roles[0]["services"] == ["jupyterhub-idle-culler-service"]
    assert cfg.JupyterHub.services[0]["name"] == "jupyterhub-idle-culler-service"
