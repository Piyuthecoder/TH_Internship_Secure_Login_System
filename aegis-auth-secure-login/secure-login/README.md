# Aegis Auth — Secure Login System

A reference-quality Flask authentication system: registration, login, session
management, and optional TOTP two-factor authentication, built around the
practices that actually stop the common attacks against login pages.

## Features

- **Argon2id password hashing** (`argon2-cffi`) — the current OWASP-recommended
  algorithm, memory-hard and salted per-user. Plaintext passwords are never stored or logged.
- **Parameterized SQL everywhere** — every database call in `database.py` binds
  user input as a query parameter, so there is no code path where input can be
  interpreted as SQL (the actual fix for SQL injection, not just "escaping").
- **Input validation** — server-side checks on username format, email format,
  and password strength (length + character variety), independent of any
  client-side JavaScript.
- **CSRF protection** on every form (`Flask-WTF`'s `CSRFProtect`).
- **Server-side sessions** — HttpOnly + SameSite cookies, 30-minute idle
  timeout, and a logout that clears the session server-side.
- **Account lockout** — 5 failed logins locks the account for 15 minutes,
  mitigating brute-force and credential-stuffing attempts.
- **Audit log** — every login attempt (success or failure) is recorded with
  timestamp and IP, visible to the account owner on their dashboard.
- **Optional TOTP 2FA** — enable from the dashboard, scan the QR code with any
  authenticator app (Google Authenticator, Authy, 1Password, etc.).

## Quick start

```bash
pip install -r requirements.txt
python app.py
```

Then open **http://127.0.0.1:5000**. The SQLite database (`secure_login.db`)
is created automatically on first run.

## Project structure

```
app.py              Routes and request handling
auth.py             Password hashing, validation, lockout logic
database.py         All SQL — every query parameterized
config.py           App/session/security configuration
templates/          Jinja2 templates (autoescaping is on by default,
                     which is what prevents stored-input XSS)
static/css/         Stylesheet
```

## Before deploying this anywhere real

This is built to demonstrate secure patterns clearly, not as a drop-in
production service. Before exposing it beyond localhost:

1. **Serve over HTTPS** and set `FORCE_HTTPS=1` so `SESSION_COOKIE_SECURE`
   is enabled — without TLS, session cookies can be intercepted regardless
   of any other setting here.
2. **Set a real `SECRET_KEY`** as an environment variable (a random one is
   generated on each restart otherwise, which invalidates existing sessions).
3. **Run behind a production WSGI server** (gunicorn, uWSGI) instead of
   Flask's development server, which prints its own warning on startup.
4. **Move off SQLite** to Postgres/MySQL for concurrent write load, and put
   the database file outside the web root either way.
5. **Add rate limiting at the network layer** (e.g. a reverse proxy or
   `Flask-Limiter`) in addition to the per-account lockout already here —
   lockout alone doesn't stop distributed attempts across many accounts.
6. **Recovery flow**: there's no "forgot password" flow yet. Add one using
   signed, single-use, short-lived tokens sent to the verified email — don't
   let a user reset a password by proving something guessable.
7. Review `auth.py`'s Argon2 parameters (`time_cost`, `memory_cost`) against
   your server's actual hardware; heavier is better security as long as
   login latency stays acceptable.

## Why Argon2id over bcrypt

Both are reasonable choices. Argon2id won the 2015 Password Hashing
Competition and is OWASP's current top recommendation because it's tunable
for both time and memory cost, which makes GPU/ASIC cracking attempts far
more expensive than against bcrypt's time-only cost factor. Swapping to
bcrypt would only mean changing the three functions in `auth.py`
(`hash_password`, `verify_password`, `needs_rehash`).
