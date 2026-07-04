import os
from datetime import timedelta

# In production, set SECRET_KEY as an environment variable and never commit it.
# A random key is generated here so the app runs out of the box for evaluation/demo purposes.
SECRET_KEY = os.environ.get("SECRET_KEY") or os.urandom(32).hex()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_PATH = os.path.join(BASE_DIR, "secure_login.db")

# --- Session security ---
SESSION_COOKIE_HTTPONLY = True       # JS cannot read the session cookie (mitigates XSS token theft)
SESSION_COOKIE_SAMESITE = "Lax"      # Mitigates CSRF via cross-site requests
SESSION_COOKIE_SECURE = os.environ.get("FORCE_HTTPS", "0") == "1"  # Set to True behind HTTPS in production
PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)

# --- Account lockout policy (brute-force mitigation) ---
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15

# --- Password policy ---
PASSWORD_MIN_LENGTH = 10

# --- App branding ---
APP_NAME = "Aegis Auth"
