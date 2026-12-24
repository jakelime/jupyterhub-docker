"""Focused unit tests for env_authenticator."""

import asyncio
import importlib
import json
import logging
import runpy
import sys
import types
from datetime import UTC, datetime
from pathlib import Path

import pytest

SRC_DIR = Path(__file__).resolve().parent.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import env_authenticator


def assert_authenticated_as(result, username: str, email: str) -> None:
    assert result == {
        "name": username,
        "user_info": {"email": email},
    }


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


def test_generate_random_password_matches_policy() -> None:
    for length in (1, 2, 22, 64):
        generated = env_authenticator.generate_random_password(length)
        assert len(generated) == length
        assert generated.isalnum()
        assert generated[0].isalpha()
    with pytest.raises(ValueError, match="at least 1"):
        env_authenticator.generate_random_password(0)


def test_email_validation_is_stengg_only() -> None:
    assert env_authenticator.validate_email(" user.name@STENGG.COM ")
    assert env_authenticator.validate_email("first.last+tag@stengg.com")
    assert not env_authenticator.validate_email("user@gmail.com")
    assert not env_authenticator.validate_email("user@stengg.com.evil.invalid")
    assert not env_authenticator.validate_email(".user@stengg.com")
    assert not env_authenticator.validate_email("user..name@stengg.com")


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


def test_load_users_file_with_email_objects(tmp_path: Path) -> None:
    users_file = tmp_path / "users.json"
    users_file.write_text(
        json.dumps(
            {
                "Alice": {
                    "password_hash": "scrypt:16384:8:1:aa:bb",
                    "email": "alice@stengg.com",
                },
                "bob": "legacy-secret",
            }
        ),
        encoding="utf-8",
    )
    assert env_authenticator.load_users(users_file=users_file) == {
        "alice": "scrypt:16384:8:1:aa:bb",
        "bob": "legacy-secret",
    }
    assert env_authenticator.load_user_emails(users_file=users_file) == {
        "alice": "alice@stengg.com"
    }
    with pytest.raises(ValueError, match="Missing email"):
        env_authenticator.validate_provisioned_emails(
            env_authenticator.load_users(users_file=users_file),
            env_authenticator.load_user_emails(users_file=users_file),
        )


def test_load_user_emails_from_json_environment() -> None:
    definitions = json.dumps(
        {
            "Alice": {
                "password_hash": "secret",
                "email": "alice@stengg.com",
            }
        }
    )
    assert env_authenticator.load_user_emails(users_env=definitions) == {
        "alice": "alice@stengg.com"
    }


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
            self.user_emails = {}
            self.password_db_path = ""
            self.minimum_password_length = 8
            self.enable_signup = False
            self.password_reset_delivery = "disabled"
            self.password_reset_public_url = ""
            self.password_reset_lifetime_seconds = 7200
            self.password_reset_max_attempts = 5
            self.password_reset_request_cooldown_seconds = 60
            self.smtp_host = ""
            self.smtp_port = 587
            self.smtp_username = ""
            self.smtp_password = ""
            self.smtp_sender = "jupyterhub@stengg.com"
            self.smtp_use_ssl = False
            self.smtp_use_tls = True
            self.reset_api_url = ""
            self.reset_api_token = ""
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
    fake_traitlets.Bool = lambda default=False, **kw: default  # type: ignore[attr-defined]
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


def test_password_store_managed_accounts_and_resets(tmp_path: Path) -> None:
    store = env_authenticator.PasswordStore(tmp_path / "jupyterhub.sqlite")
    password_hash = env_authenticator.hash_password("initial-pass", n=1024)
    account = store.create_managed_account(
        "alice", "alice@stengg.com", password_hash
    )
    assert account.source == "managed"
    assert store.get_managed_account("alice") == account
    assert store.get_managed_account_by_email("ALICE@STENGG.COM") == account

    new_hash = env_authenticator.hash_password("updated-pass", n=1024)
    assert store.update_managed_password("alice", new_hash)
    assert store.get_managed_account("alice").password_hash == new_hash  # type: ignore[union-attr]

    reset = store.create_reset(
        "alice",
        "alice@stengg.com",
        lifetime_seconds=7200,
        max_attempts=3,
    )
    assert len(reset.code) == 8
    assert reset.code.isdecimal()
    assert store.verify_reset_url(reset.request_id, reset.token) == "alice"
    assert store.verify_reset_url(reset.request_id, "wrong-token") is None
    assert store.verify_reset_code("alice@stengg.com", reset.code) == (
        "alice",
        reset.request_id,
    )
    assert store.consume_reset(reset.request_id)
    assert not store.consume_reset(reset.request_id)
    assert store.verify_reset_url(reset.request_id, reset.token) is None


def test_password_store_reset_expires_and_limits_attempts(tmp_path: Path) -> None:
    store = env_authenticator.PasswordStore(tmp_path / "jupyterhub.sqlite")
    expired = store.create_reset(
        "alice",
        "alice@stengg.com",
        lifetime_seconds=-1,
        max_attempts=3,
    )
    assert store.verify_reset_url(expired.request_id, expired.token) is None
    assert store.verify_reset_code("alice@stengg.com", expired.code) is None

    active = store.create_reset(
        "alice",
        "alice@stengg.com",
        lifetime_seconds=7200,
        max_attempts=2,
    )
    assert store.verify_reset_url(active.request_id, "bad-token-1") is None
    assert store.verify_reset_url(active.request_id, "bad-token-2") is None
    assert store.verify_reset_url(active.request_id, active.token) is None


def test_password_store_throttles_recent_reset_requests(tmp_path: Path) -> None:
    store = env_authenticator.PasswordStore(tmp_path / "jupyterhub.sqlite")
    store.create_reset(
        "alice",
        "alice@stengg.com",
        lifetime_seconds=7200,
        max_attempts=5,
    )
    with pytest.raises(env_authenticator.PasswordResetThrottledError):
        store.create_reset(
            "alice",
            "alice@stengg.com",
            lifetime_seconds=7200,
            max_attempts=5,
            cooldown_seconds=60,
        )


def test_api_password_reset_delivery_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    captured = {}

    class _Response:
        status = 202

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

    def _urlopen(req, timeout):
        captured["url"] = req.full_url
        captured["method"] = req.method
        captured["headers"] = dict(req.header_items())
        captured["payload"] = json.loads(req.data)
        captured["timeout"] = timeout
        return _Response()

    monkeypatch.setattr(env_authenticator.request, "urlopen", _urlopen)
    expires_at = datetime.fromtimestamp(2_000_000_000, UTC)
    delivery = env_authenticator.ApiResetDelivery(
        url="https://reset-api.stengg.com/v1/messages",
        token="service-token",
        timeout=7.0,
    )
    delivery.send(
        env_authenticator.PasswordResetMessage(
            username="alice",
            email="alice@stengg.com",
            code="12345678",
            reset_url="https://jupyterhub/reset/secret",
            expires_at=expires_at,
        )
    )

    assert captured["url"] == "https://reset-api.stengg.com/v1/messages"
    assert captured["method"] == "POST"
    assert captured["timeout"] == 7.0
    assert captured["headers"]["Content-type"] == "application/json"
    assert captured["headers"]["Authorization"] == "Bearer service-token"
    assert captured["headers"]["Idempotency-key"]
    assert captured["payload"] == {
        "schema_version": 1,
        "event": "jupyterhub.password_reset.requested",
        "recipient": {
            "username": "alice",
            "email": "alice@stengg.com",
        },
        "reset": {
            "otp": "12345678",
            "reset_url": "https://jupyterhub/reset/secret",
            "expires_at": expires_at.isoformat(),
        },
    }


def test_env_authenticator_authenticate_flow(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise EnvAuthenticator.authenticate with minimal jupyterhub/traitlets stubs."""
    reloaded = _install_jupyterhub_stubs(monkeypatch)
    try:
        alice_hash = reloaded.hash_password("good-pass", n=1024)
        auth = reloaded.EnvAuthenticator(
            users={"Alice": alice_hash},
            user_emails={"Alice": "alice@stengg.com"},
            allowed_failed_logins=2,
            lockout_seconds=600,
        )

        # Password change route is not registered when password_db_path is empty
        assert [path for path, _ in auth.get_handlers(None)] == ["/login"]

        # Valid login normalizes username
        assert_authenticated_as(
            asyncio.run(
                auth.authenticate(
                    None,
                    {"username": " Alice ", "password": "good-pass"},
                )
            ),
            "alice",
            "alice@stengg.com",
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
            user_emails={"alice": "alice@stengg.com"},
            password_db_path=str(db_file),
            minimum_password_length=8,
            allowed_failed_logins=3,
            lockout_seconds=600,
        )

        assert [path for path, _ in auth.get_handlers(None)] == [
            "/login",
            "/change-password",
            "/admin/user-emails",
            r"/reset-password/([^/]+)/([^/]+)",
            "/reset-password",
            "/admin/reset-password",
        ]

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
        assert_authenticated_as(
            asyncio.run(
                auth.authenticate(
                    None,
                    {"username": "alice", "password": "new-secret-1"},
                )
            ),
            "alice",
            "alice@stengg.com",
        )

        # Simulate container restart with unchanged .env -> user-changed password persists
        auth_restarted = reloaded.EnvAuthenticator(
            users={"alice": initial_hash},
            user_emails={"alice": "alice@stengg.com"},
            password_db_path=str(db_file),
        )
        assert_authenticated_as(
            asyncio.run(
                auth_restarted.authenticate(
                    None, {"username": "alice", "password": "new-secret-1"}
                )
            ),
            "alice",
            "alice@stengg.com",
        )

        # Simulate admin rotating alice's password in .env -> override cleared on startup
        admin_reset_hash = reloaded.hash_password("admin-reset-pw", n=1024)
        auth_after_reset = reloaded.EnvAuthenticator(
            users={"alice": admin_reset_hash},
            user_emails={"alice": "alice@stengg.com"},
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
        assert_authenticated_as(
            asyncio.run(
                auth_after_reset.authenticate(
                    None, {"username": "alice", "password": "admin-reset-pw"}
                )
            ),
            "alice",
            "alice@stengg.com",
        )
    finally:
        monkeypatch.undo()
        importlib.reload(env_authenticator)


def test_env_authenticator_signup_and_admin_reset(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    reloaded = _install_jupyterhub_stubs(monkeypatch)
    db_file = tmp_path / "jupyterhub.sqlite"
    try:
        admin_hash = reloaded.hash_password("admin-pass", n=1024)
        auth = reloaded.EnvAuthenticator(
            users={"admin": admin_hash},
            user_emails={"admin": "admin@stengg.com"},
            password_db_path=str(db_file),
            minimum_password_length=8,
            enable_signup=True,
            admin_users={"admin"},
        )

        ok, message = auth.create_account(
            "alice", "alice@gmail.com", "password-1", "password-1"
        )
        assert not ok
        assert "@stengg.com" in message

        ok, message = auth.create_account(
            "alice", "alice@stengg.com", "password-1", "different-1"
        )
        assert not ok
        assert "do not match" in message

        ok, message = auth.create_account(
            "Alice", "Alice@STENGG.COM", "password-1", "password-1"
        )
        assert ok
        assert "created" in message.lower()
        assert auth.check_allowed("alice")
        assert_authenticated_as(
            asyncio.run(
                auth.authenticate(
                    None,
                    {"username": "alice", "password": "password-1"},
                )
            ),
            "alice",
            "alice@stengg.com",
        )

        ok, _, reset = auth.admin_reset_password("alice")
        assert ok
        assert reset is not None
        assert len(reset) == 22
        assert reset[0].isalpha()
        assert reset.isalnum()
        assert_authenticated_as(
            asyncio.run(
                auth.authenticate(
                    None,
                    {"username": "alice", "password": reset},
                )
            ),
            "alice",
            "alice@stengg.com",
        )

        ok, _ = auth.create_account(
            "bob", "alice@stengg.com", "password-2", "password-2"
        )
        assert not ok
    finally:
        monkeypatch.undo()
        importlib.reload(env_authenticator)


def test_env_authenticator_delivers_password_reset(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    reloaded = _install_jupyterhub_stubs(monkeypatch)
    db_file = tmp_path / "jupyterhub.sqlite"

    class _Delivery:
        def __init__(self) -> None:
            self.messages = []

        def send(self, message):
            self.messages.append(message)

    try:
        auth = reloaded.EnvAuthenticator(
            users={},
            password_db_path=str(db_file),
            enable_signup=True,
        )
        created, _ = auth.create_account(
            "alice", "alice@stengg.com", "initial-pass", "initial-pass"
        )
        assert created
        delivery = _Delivery()
        auth._reset_delivery = delivery

        assert auth.request_password_reset(
            "alice@stengg.com", "https://localhost/jupyterhub/hub"
        )
        assert len(delivery.messages) == 1
        message = delivery.messages[0]
        assert message.email == "alice@stengg.com"
        assert len(message.code) == 8
        assert message.reset_url.startswith(
            "https://localhost/jupyterhub/hub/reset-password/"
        )

        verified = auth.verify_reset_code("alice@stengg.com", message.code)
        assert verified is not None
        username, request_id = verified
        ok, result = auth.complete_password_reset(
            username, request_id, "new-password", "new-password"
        )
        assert ok
        assert "reset" in result.lower()
        assert_authenticated_as(
            asyncio.run(
                auth.authenticate(
                    None,
                    {"username": "alice", "password": "new-password"},
                )
            ),
            "alice",
            "alice@stengg.com",
        )
        assert auth.verify_reset_code("alice@stengg.com", message.code) is None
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
            user_emails={"alice": "alice@stengg.com"},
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
        assert_authenticated_as(
            asyncio.run(
                auth.authenticate(
                    None,
                    {"username": "alice", "password": "updated-password-1"},
                )
            ),
            "alice",
            "alice@stengg.com",
        )
    finally:
        monkeypatch.undo()
        importlib.reload(env_authenticator)


def test_admin_user_emails_handler(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    reloaded = _install_jupyterhub_stubs(monkeypatch)
    db_file = tmp_path / "jupyterhub.sqlite"
    try:
        auth = reloaded.EnvAuthenticator(
            users={"admin": reloaded.hash_password("admin-pass", n=1024)},
            user_emails={"admin": "admin@stengg.com"},
            password_db_path=str(db_file),
            enable_signup=True,
        )

        handler = reloaded.AdminUserEmailsHandler()
        handler.current_user = types.SimpleNamespace(name="admin", admin=True)
        handler.authenticator = auth
        headers = {}
        payload = {}

        handler.set_header = lambda key, value: headers.setdefault(key, value)
        handler.write = lambda body: payload.update(json.loads(body))

        asyncio.run(handler.get())

        assert headers["Content-Type"] == "application/json"
        assert payload["emails"] == {"admin": "admin@stengg.com"}

        ok, _ = auth.create_account(
            "alice",
            "alice@stengg.com",
            "alice-pass",
            "alice-pass",
        )
        assert ok
        asyncio.run(handler.get())
        assert payload["emails"] == {
            "admin": "admin@stengg.com",
            "alice": "alice@stengg.com",
        }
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
    monkeypatch.setenv(
        "JUPYTERHUB_USER_EMAILS",
        "jfroot:jfroot@stengg.com,alice:alice@stengg.com",
    )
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
    assert cfg.EnvAuthenticator.enable_signup is True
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
