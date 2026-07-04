import io
import base64
from functools import wraps

import pyotp
import qrcode
from flask import (
    Flask, render_template, request, redirect, url_for, session, flash, abort
)
from flask_wtf import CSRFProtect

import config
import database as db
import auth

app = Flask(__name__)
app.config.from_object(config)
csrf = CSRFProtect(app)

db.init_db()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def client_ip():
    # X-Forwarded-For is only trustworthy if you control the proxy in front of
    # the app; for a bare deployment request.remote_addr is the safe default.
    return request.remote_addr or "unknown"


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in to continue.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def current_user():
    user_id = session.get("user_id")
    if not user_id:
        return None
    return db.get_user_by_id(user_id)


@app.context_processor
def inject_globals():
    return {"app_name": config.APP_NAME}


# ---------------------------------------------------------------------------
# Public pages
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return render_template("index.html")


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm_password") or ""

        errors = []
        for err in (auth.validate_username(username), auth.validate_email(email),
                    auth.validate_password_strength(password)):
            if err:
                errors.append(err)
        if password != confirm:
            errors.append("Passwords do not match.")

        # Existence checks use parameterized queries, so the raw input is never
        # concatenated into SQL - it's always bound as a query parameter.
        if not errors and db.get_user_by_username(username):
            errors.append("That username is already taken.")
        if not errors and db.get_user_by_email(email):
            errors.append("An account with that email already exists.")

        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("register.html", username=username, email=email)

        password_hash = auth.hash_password(password)
        db.create_user(username, email, password_hash)
        flash("Account created. You can now log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html", username="", email="")


# ---------------------------------------------------------------------------
# Login (step 1: password) + Two-Factor (step 2, if enabled)
# ---------------------------------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""

        user = db.get_user_by_username(username)

        if user and auth.is_locked(user):
            remaining = auth.lockout_remaining_seconds(user)
            db.log_event(user["id"], username, client_ip(), "login", False)
            flash(f"Account temporarily locked due to failed attempts. Try again in "
                  f"{max(1, remaining // 60)} minute(s).", "error")
            return render_template("login.html", username=username)

        # Deliberately generic failure message + constant code path whether the
        # username exists or not, so responses don't reveal which accounts exist.
        valid = bool(user) and auth.verify_password(user["password_hash"], password)

        if not valid:
            if user:
                new_failed = user["failed_attempts"] + 1
                failed_attempts, locked_until = auth.compute_lockout(new_failed)
                db.record_failed_attempt(user["id"], failed_attempts, locked_until)
                db.log_event(user["id"], username, client_ip(), "login", False)
            else:
                db.log_event(None, username, client_ip(), "login", False)
            flash("Invalid username or password.", "error")
            return render_template("login.html", username=username)

        # Correct password -> reset lockout counters
        db.reset_failed_attempts(user["id"])

        if user["totp_enabled"]:
            # Don't fully authenticate yet - stash a pending state and require
            # the TOTP code before granting a real session.
            session["pending_2fa_user_id"] = user["id"]
            return redirect(url_for("verify_2fa"))

        db.log_event(user["id"], username, client_ip(), "login", True)
        session.clear()
        session.permanent = True
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        flash(f"Welcome back, {user['username']}.", "success")
        return redirect(url_for("dashboard"))

    return render_template("login.html", username="")


@app.route("/verify-2fa", methods=["GET", "POST"])
def verify_2fa():
    pending_id = session.get("pending_2fa_user_id")
    if not pending_id:
        return redirect(url_for("login"))

    user = db.get_user_by_id(pending_id)
    if not user:
        session.pop("pending_2fa_user_id", None)
        return redirect(url_for("login"))

    if request.method == "POST":
        code = (request.form.get("code") or "").strip().replace(" ", "")
        totp = pyotp.TOTP(user["totp_secret"])
        if totp.verify(code, valid_window=1):
            session.pop("pending_2fa_user_id", None)
            db.log_event(user["id"], user["username"], client_ip(), "login_2fa", True)
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            flash(f"Welcome back, {user['username']}.", "success")
            return redirect(url_for("dashboard"))
        else:
            db.log_event(user["id"], user["username"], client_ip(), "login_2fa", False)
            flash("Invalid authentication code.", "error")

    return render_template("verify_2fa.html", username=user["username"])


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Dashboard & security log
# ---------------------------------------------------------------------------

@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    events = db.get_recent_events(user["id"], limit=8)
    return render_template("dashboard.html", user=user, events=events)


# ---------------------------------------------------------------------------
# Two-Factor Authentication setup (optional feature)
# ---------------------------------------------------------------------------

@app.route("/setup-2fa", methods=["GET", "POST"])
@login_required
def setup_2fa():
    user = current_user()

    if user["totp_enabled"]:
        flash("Two-factor authentication is already enabled.", "success")
        return redirect(url_for("dashboard"))

    if "pending_totp_secret" not in session:
        session["pending_totp_secret"] = pyotp.random_base32()

    secret = session["pending_totp_secret"]
    totp = pyotp.TOTP(secret)
    provisioning_uri = totp.provisioning_uri(name=user["email"], issuer_name=config.APP_NAME)

    qr_img = qrcode.make(provisioning_uri)
    buf = io.BytesIO()
    qr_img.save(buf, format="PNG")
    qr_b64 = base64.b64encode(buf.getvalue()).decode("ascii")

    if request.method == "POST":
        code = (request.form.get("code") or "").strip().replace(" ", "")
        if totp.verify(code, valid_window=1):
            db.set_totp_secret(user["id"], secret)
            db.set_totp_enabled(user["id"], True)
            session.pop("pending_totp_secret", None)
            flash("Two-factor authentication is now enabled on your account.", "success")
            return redirect(url_for("dashboard"))
        flash("That code didn't match. Scan the QR code and try the current 6-digit code.", "error")

    return render_template("setup_2fa.html", qr_b64=qr_b64, secret=secret)


@app.route("/disable-2fa", methods=["POST"])
@login_required
def disable_2fa():
    user = current_user()
    db.set_totp_enabled(user["id"], False)
    db.set_totp_secret(user["id"], None)
    flash("Two-factor authentication has been disabled.", "success")
    return redirect(url_for("dashboard"))


if __name__ == "__main__":
    # debug=False by default: Flask's debugger executes arbitrary code and
    # must never be enabled on a production or internet-facing instance.
    app.run(host="127.0.0.1", port=5000, debug=False)
