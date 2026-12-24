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
   JUPYTERHUB_USER_EMAILS="jfroot:jfroot@stengg.com,jakelim:jakelim@stengg.com"
   ADMIN_USERS="jfroot,jakelim"
   ```

   Every account must have a unique `@stengg.com` email. Missing, duplicate, or
   non-company emails cause JupyterHub configuration to fail at startup.

   Alternatively, manage users in a mounted JSON file
   (`secrets/jupyterhub_users.json`, which is gitignored) and point
   `JUPYTERHUB_USERS_FILE` to it in `src-jupyterhub/.env.docker`. Omit
   `--username` when generating hashes for JSON values:

   ```bash
   uv run python src-jupyterhub/env_authenticator.py hash-password
   ```

   Example `secrets/jupyterhub_users.json`:

   ```json
   {
     "jfroot": {
       "password_hash": "scrypt:16384:8:1:<salt_hex>:<hash_hex>",
       "email": "jfroot@stengg.com"
     },
     "jakelim": {
       "password_hash": "scrypt:16384:8:1:<salt_hex>:<hash_hex>",
       "email": "jakelim@stengg.com"
     }
   }
   ```

   In `src-jupyterhub/.env.docker`:

   ```dotenv
   JUPYTERHUB_USERS_FILE="/mounted-secrets/jupyterhub_users.json"
   ADMIN_USERS="jfroot,jakelim"
   ```

   Legacy `"username": "scrypt:..."` JSON entries are accepted, but their
   emails must then be supplied with `JUPYTERHUB_USER_EMAILS`. If both
   `JUPYTERHUB_USERS` and `JUPYTERHUB_USERS_FILE` are set, entries in
   `JUPYTERHUB_USERS_FILE` override matching usernames and emails.

3. Apply changes:

   ```bash
   docker compose up -d --build jupyterhub
   ```

   Removing a user from `JUPYTERHUB_USERS` and recreating the container immediately revokes their login access.

### Account Creation

Account creation is enabled by default. Set
`JUPYTERHUB_ENABLE_SIGNUP="true"` in `src-jupyterhub/.env.docker` explicitly
to show **Create account** on the sign-in page and enable the signup route.
Set it to `"false"` to disable account creation.

After changing or enabling signup, rebuild and recreate JupyterHub:

```bash
docker compose up -d --build jupyterhub
```

Then open or share this direct URL:

```text
https://localhost/jupyterhub/hub/signup
```

It is also available from the **Create account** link on:

```text
https://localhost/jupyterhub/hub/login
```

New accounts require:

- A unique JupyterHub username.
- A unique `@stengg.com` email.
- A password meeting `JUPYTERHUB_MIN_PASSWORD_LENGTH` (default `8`).
- Matching password and confirmation fields.

Registered users are stored in the `env_auth_accounts` table in
`/dbdata/jupyterhub.sqlite` and can sign in immediately. Provisioned `.env`
users remain declaratively managed; SQLite users remain until explicitly
removed from the database.

The JupyterHub `/jupyterhub/hub/admin` table includes an **Email** column.
Emails come from `JUPYTERHUB_USER_EMAILS` or the `email` field in
`JUPYTERHUB_USERS_FILE`, and are exposed only through an admin-only
`/jupyterhub/hub/admin/user-emails` endpoint.

### Self-Service Password Changes & Admin Resets

- Logged-in users can change their own password at `/jupyterhub/hub/change-password` (via the **Change Password** link in the navbar).
- Updated `scrypt` password hashes are stored in the `env_auth_passwords` table inside `/dbdata/jupyterhub.sqlite` alongside a SHA-256 fingerprint (`env_seed_digest`) of that user's current `.env` entry.
- **Normal restarts** (`docker compose up -d` with unchanged `.env`): user-changed passwords persist.
- **Admin password reset**: JupyterHub admins can open **Reset User Password**
  in the navbar. The Hub generates a 22-character alphanumeric password that
  starts with a letter, saves a new scrypt hash, and displays the password
  exactly once. Share it through an approved secure channel.
- **Declarative admin reset**: alternatively, replace an environment-provisioned
  user's hash in `JUPYTERHUB_USERS` and run `docker compose up -d jupyterhub`.
  `EnvAuthenticator` detects the `.env` change and clears the old SQLite
  override.

### Forgot Password

Set `JUPYTERHUB_PASSWORD_RESET_DELIVERY` to one of:

- `smtp`: sends reset mail through an internal SMTP relay.
- `api`: posts reset details to the future password-reset API service.
- `disabled`: hides forgot-password delivery and keeps reset endpoints for
  pre-existing requests unavailable.

The delivered message contains:

- An 8-digit random one-time code.
- A URL in the form
  `/jupyterhub/hub/reset-password/{request-id}/{reset-token}`.
- A two-hour expiry (`JUPYTERHUB_PASSWORD_RESET_LIFETIME_SECONDS=7200`).

The URL token and manual code are stored only as SHA-256 digests in
`env_auth_password_resets`. Failed attempts are limited (default `5`) and used
requests cannot be replayed. Requests for the same account are throttled for
60 seconds by default. A user can either open the emailed URL or enter their
email and the 8-digit code manually at `/jupyterhub/hub/reset-password`.

> The 8-digit value is an 8-digit one-time password (OTP), not an RFC 6238 TOTP.
> It is generated for one request and remains valid for two hours, rather than
> being recalculated from a 30-second TOTP time step.

#### SMTP Example

```dotenv
JUPYTERHUB_PASSWORD_RESET_DELIVERY="smtp"
JUPYTERHUB_PUBLIC_URL="https://jetforge.stengg.com/jupyterhub"
JUPYTERHUB_SMTP_HOST="smtp.stengg.com"
JUPYTERHUB_SMTP_PORT="587"
JUPYTERHUB_SMTP_USE_TLS="true"
JUPYTERHUB_SMTP_USERNAME=""
JUPYTERHUB_SMTP_PASSWORD=""
JUPYTERHUB_SMTP_SENDER="jupyterhub@stengg.com"
```

For implicit TLS, set `JUPYTERHUB_SMTP_PORT="465"`,
`JUPYTERHUB_SMTP_USE_SSL="true"`, and `JUPYTERHUB_SMTP_USE_TLS="false"`.

#### Future API Delivery Schema

Set `JUPYTERHUB_PASSWORD_RESET_DELIVERY="api"`,
`JUPYTERHUB_RESET_API_URL`, and optionally `JUPYTERHUB_RESET_API_TOKEN`.
The Hub sends `Content-Type: application/json`, a Bearer token when configured,
and an idempotency key. Suggested request schema:

```http
POST /v1/messages
Authorization: Bearer <token>
Content-Type: application/json
Idempotency-Key: <sha256-digest>

{
  "schema_version": 1,
  "event": "jupyterhub.password_reset.requested",
  "recipient": {
    "username": "jfroot",
    "email": "jfroot@stengg.com"
  },
  "reset": {
    "otp": "12345678",
    "reset_url": "https://jetforge.stengg.com/jupyterhub/hub/reset-password/<request-id>/<token>",
    "expires_at": "2026-12-24T13:00:00+00:00"
  }
}
```

Recommended API responses: `202 Accepted` with a message ID, idempotent
`202` for a replayed `Idempotency-Key`, and `4xx/5xx` errors without reflecting
the OTP or token in the response body. The API service should send through an
approved internal mail provider, redact OTP/token fields from logs, and expire
queued messages after the reset expiry.

## Persistence Layout

- `/dbdata/jupyterhub.sqlite` (`dbdata` volume, subpath `jupyterhub`):
  JupyterHub SQLite database, including `env_auth_accounts`,
  `env_auth_passwords`, and `env_auth_password_resets`.
- `/appdata/jupyterhub_cookie_secret` & `/appdata/jupyterhub_token_keys` (`appdata` volume, subpath `jupyterhub`): cookie secret and JupyterHub 6.3 OIDC signing keys.
- `jupyterhub-user-{username}` Docker volumes: per-user notebook working directories (`/home/jovyan/work`).

## Airgapped Single-User Image

Set `DOCKER_SPAWNER_IMAGE` in the root `.env` (see root `.env.example`) to the tag of your manually loaded single-user image. Ensure the `jupyterhub` package inside that image matches Hub version `6.3.0` (see `resources/Dockerfile.user`).
