import base64
import json
import os
import secrets
import smtplib
import ssl
import statistics
import time
from email.message import EmailMessage

import pyotp
import webauthn
from email_validator import EmailNotValidError, validate_email
from flask import abort, flash, g, redirect, render_template, request, session
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    PublicKeyCredentialDescriptor,
    UserVerificationRequirement,
)
from werkzeug.security import check_password_hash, generate_password_hash

DUMMY = generate_password_hash(secrets.token_hex())
UV = UserVerificationRequirement.REQUIRED


def send_mail(email, subject, body):
    host = os.getenv("SHOP_SMTP_HOST")
    if not host:
        print(f"Local verification for {email} - {body}", flush=True)
        return
    message = EmailMessage()
    message["From"] = os.environ["SHOP_SMTP_USER"]
    message["To"] = email
    message["Subject"] = subject
    message.set_content(body)
    try:
        with smtplib.SMTP_SSL(
            host, 465, context=ssl.create_default_context(), timeout=6
        ) as smtp:
            smtp.login(os.environ["SHOP_SMTP_USER"], os.environ["SHOP_SMTP_PASSWORD"])
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException):
        abort(503, "Code delivery unavailable. Try again later.")


def rotate(uid=None, **state):
    g.db.execute("DELETE FROM sessions WHERE sid=? OR expires<=?", (g.sid, time.time()))
    session.clear()
    g.sid = session["sid"] = secrets.token_urlsafe()
    g.state = state
    g.db.execute(
        "INSERT INTO sessions VALUES(?,?,?,?)",
        (g.sid, uid, time.time() + (7200 if uid else 300), "{}"),
    )


def risk(email, rhythm):
    history = g.db.execute(
        """SELECT ip,rhythm FROM events WHERE email=? AND risk IS NOT NULL
                            ORDER BY at DESC,rowid DESC LIMIT 20""",
        (email,),
    ).fetchall()
    flags = []
    samples = [row["rhythm"] for row in history if row["rhythm"]]
    if history and request.remote_addr != history[0]["ip"]:
        flags.append("Network changed")
    if rhythm and len(samples) >= 5:
        z = abs(rhythm - statistics.mean(samples)) / max(20, statistics.pstdev(samples))
        if z > 3:
            flags.append("Unusual typing interval")
    if not 7 <= time.localtime().tm_hour < 23:
        flags.append("Outside daytime hours")
    return ", ".join(flags) or "Routine"


def complete(user):
    rhythm = g.state.get("rhythm")
    result = risk(user["email"], rhythm)
    g.db.execute(
        "INSERT INTO events VALUES(?,?,?,?,?)",
        (user["email"], request.remote_addr, int(time.time()), rhythm, result),
    )
    rotate(user["id"])
    if result != "Routine":
        flash("Sign-in notice · " + result)
    return redirect("/account")


def install(app, csrf, field):
    saml_on = bool(os.getenv("SHOP_SAML"))
    app.config["SAML"] = saml_on
    if saml_on:
        from federation import configure

        configure(app, csrf, rotate)
    origin = (
        "https://localhost:54321"
        if app.config["SESSION_COOKIE_SECURE"]
        else "http://localhost:54321"
    )

    @app.route("/register", methods=["GET", "POST"])
    @app.route("/login", methods=["GET", "POST"])
    def login():
        register = request.path == "/register"
        if g.user:
            return redirect("/account")
        if request.method == "GET":
            return render_template("auth.html", register=register)
        try:
            email = validate_email(
                field("email", 254),
                check_deliverability=False,
                strict=True,
                allow_smtputf8=False,
            ).ascii_email.lower()
        except EmailNotValidError:
            abort(400, "Enter a valid email address.")
        now = int(time.time())
        db = g.db.execute
        db("DELETE FROM events WHERE at<?", (now - 2592000,))
        n = db(
            """SELECT count(*) FROM events WHERE at>? AND risk IS NULL
                AND (email=? OR ip=?)""",
            (now - 300, email, request.remote_addr),
        ).fetchone()[0]
        if n >= 15:
            abort(429, "Too many attempts. Wait five minutes.")
        db(
            "INSERT INTO events(email,ip,at) VALUES(?,?,?)",
            (email, request.remote_addr, now),
        )
        pw = request.form.get("password", "")
        if not 12 <= len(pw) <= 128:
            abort(400, "Use 12 to 128 password characters.")
        if register:
            db(
                "INSERT OR IGNORE INTO users(email,name,pw) VALUES(?,?,?)",
                (email, field("name"), generate_password_hash(pw)),
            )
        user = db("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if (
            not check_password_hash(user["pw"] if user else DUMMY, pw)
            or not user["active"]
        ):
            flash("Unable to sign in. Check your details or contact the store.")
            return redirect("/login")
        interval = request.form.get("rhythm", "")
        interval = (
            int(interval)
            if interval.isascii() and interval.isdigit() and len(interval) < 5
            else None
        )
        rotate(pending=user["id"], attempts=0, rhythm=interval)
        if not user["totp"]:
            code = f"{secrets.randbelow(1000000):06}"
            g.state["code"] = code
            body = (
                f"Your code is {code}. It expires in five minutes. Never share it."
                if app.config["MAIL"]
                else code
            )
            send_mail(email, "SecureShop verification", body)
        return redirect("/verify")

    @app.route("/verify", methods=["GET", "POST"])
    def verify():
        user = g.db.execute(
            "SELECT * FROM users WHERE id=? AND active", (g.state.get("pending"),)
        ).fetchone()
        if not user:
            abort(403, "Start a new sign-in. Codes expire after five minutes.")
        if request.method == "GET":
            return render_template(
                "auth.html", verify=True, totp=user["totp"], passkey=user["credential"]
            )
        code = field("code", 6)
        step = int(time.time()) // 30
        if user["totp"]:
            ok = step > user["last_step"] and pyotp.TOTP(user["totp"]).verify(
                code, for_time=step * 30
            )
            if ok:
                g.db.execute(
                    "UPDATE users SET last_step=? WHERE id=?", (step, user["id"])
                )
        else:
            ok = code.isascii() and secrets.compare_digest(code, g.state["code"])
        if not ok:
            g.state["attempts"] += 1
            if g.state["attempts"] >= 5:
                rotate()
                flash("Code expired. Sign in again.")
                return redirect("/login")
            flash("Incorrect or expired code.")
            return redirect("/verify")
        g.db.execute("UPDATE users SET confirmed=1 WHERE id=?", (user["id"],))
        return complete(user)

    @app.post("/logout")
    def logout():
        g.db.execute("DELETE FROM sessions WHERE sid=?", (g.sid,))
        g.sid = None
        session.clear()
        return redirect("/")

    @app.post("/security")
    def security():
        if g.user["totp"]:
            abort(409)
        if "code" not in request.form:
            if not check_password_hash(g.user["pw"], field("password", 128)):
                abort(403)
            g.state["seed"] = pyotp.random_base32()
            return render_template("auth.html", seed=g.state["seed"])
        seed = g.state.get("seed")
        if not seed or not pyotp.TOTP(seed).verify(field("code", 6)):
            abort(400, "Incorrect authenticator code. Restart setup.")
        g.db.execute(
            "UPDATE users SET totp=?,last_step=? WHERE id=?",
            (seed, int(time.time()) // 30, g.user["id"]),
        )
        g.db.execute(
            "DELETE FROM sessions WHERE sid<>? AND uid=?", (g.sid, g.user["id"])
        )
        g.state.pop("seed")
        flash("Authenticator enabled. Keep your app safe.")
        return redirect("/account")

    @app.post("/key")
    @app.post("/second", endpoint="second")
    def key():
        enroll = request.path == "/key"
        user = (
            g.user
            if enroll
            else g.db.execute(
                "SELECT * FROM users WHERE id=? AND active AND confirmed",
                (g.state.get("pending"),),
            ).fetchone()
        )
        if (
            not user
            or bool(user["credential"]) == enroll
            or request.host_url.rstrip("/") != origin
        ):
            abort(403, "Check your sign-in and use " + origin)
        if not request.is_json:
            if enroll:
                if not check_password_hash(user["pw"], field("password", 128)):
                    abort(403)
                opts = webauthn.generate_registration_options(
                    rp_id="localhost",
                    rp_name="SecureShop",
                    user_id=str(user["id"]).encode(),
                    user_name=user["email"],
                    authenticator_selection=webauthn.helpers.structs.AuthenticatorSelectionCriteria(
                        user_verification=UV
                    ),
                )
            else:
                opts = webauthn.generate_authentication_options(
                    rp_id="localhost",
                    user_verification=UV,
                    allow_credentials=[
                        PublicKeyCredentialDescriptor(id=user["credential"])
                    ],
                )
            g.state["challenge_until"] = time.time() + 120
            g.state["challenge"] = base64.b64encode(opts.challenge).decode()
            return json.loads(webauthn.options_to_json(opts))
        if not g.state.get("challenge") or time.time() >= g.state.pop(
            "challenge_until", 0
        ):
            abort(403)
        args = {
            "credential": request.get_json(),
            "expected_challenge": base64.b64decode(g.state.pop("challenge")),
            "expected_origin": origin,
            "expected_rp_id": "localhost",
            "require_user_verification": True,
        }
        try:
            if enroll:
                reg = webauthn.verify_registration_response(**args)
                g.db.execute(
                    "UPDATE users SET credential=?,public_key=?,counter=? WHERE id=?",
                    (
                        reg.credential_id,
                        reg.credential_public_key,
                        reg.sign_count,
                        user["id"],
                    ),
                )
            else:
                auth = webauthn.verify_authentication_response(
                    **args,
                    credential_public_key=user["public_key"],
                    credential_current_sign_count=user["counter"],
                )
                if auth.credential_id != user["credential"]:
                    abort(403)
                g.db.execute(
                    "UPDATE users SET counter=? WHERE id=?",
                    (auth.new_sign_count, user["id"]),
                )
                complete(user)
        except (WebAuthnException, ValueError, TypeError, KeyError):
            abort(403, "Unable to verify this device.")
        return {"ok": True}
