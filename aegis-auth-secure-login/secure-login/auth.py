"""
Authentication helpers: password hashing (Argon2), input validation,
and account lockout logic. Kept separate from routes so the security-critical
logic is easy to review in one place.
"""
import re
from datetime import datetime, timedelta

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHash

import config

# Argon2id (the variant argon2-cffi uses by default) is the current OWASP
# recommendation for password storage. Parameters below follow OWASP's
# baseline guidance for an interactive login (tune upward if your hardware allows).
_ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,   # 64 MB
    parallelism=2,
    hash_len=32,
    salt_len=16,
)

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def hash_password(plain_password: str) -> str:
    return _ph.hash(plain_password)


def verify_password(stored_hash: str, plain_password: str) -> bool:
    try:
        _ph.verify(stored_hash, plain_password)
        return True
    except (VerifyMismatchError, VerificationError, InvalidHash):
        return False


def needs_rehash(stored_hash: str) -> bool:
    """Lets us transparently upgrade hashes if parameters change later."""
    try:
        return _ph.check_needs_rehash(stored_hash)
    except InvalidHash:
        return False


def validate_username(username: str):
    if not username or not USERNAME_RE.match(username):
        return "Username must be 3-32 characters: letters, numbers, underscore, dot, or hyphen only."
    return None


def validate_email(email: str):
    if not email or not EMAIL_RE.match(email) or len(email) > 254:
        return "Enter a valid email address."
    return None


def validate_password_strength(password: str):
    if not password or len(password) < config.PASSWORD_MIN_LENGTH:
        return f"Password must be at least {config.PASSWORD_MIN_LENGTH} characters."
    checks = [
        (re.search(r"[a-z]", password), "one lowercase letter"),
        (re.search(r"[A-Z]", password), "one uppercase letter"),
        (re.search(r"\d", password), "one number"),
        (re.search(r"[^\w\s]", password), "one special character"),
    ]
    missing = [label for match, label in checks if not match]
    if missing:
        return "Password must include at least " + ", ".join(missing) + "."
    return None


def is_locked(user_row) -> bool:
    locked_until = user_row["locked_until"]
    if not locked_until:
        return False
    return datetime.utcnow() < datetime.fromisoformat(locked_until)


def lockout_remaining_seconds(user_row) -> int:
    locked_until = datetime.fromisoformat(user_row["locked_until"])
    return max(0, int((locked_until - datetime.utcnow()).total_seconds()))


def compute_lockout(failed_attempts: int):
    """Returns (new_failed_attempts, locked_until_iso_or_None)."""
    if failed_attempts >= config.MAX_FAILED_ATTEMPTS:
        locked_until = (datetime.utcnow() + timedelta(minutes=config.LOCKOUT_MINUTES)).isoformat()
        return failed_attempts, locked_until
    return failed_attempts, None
