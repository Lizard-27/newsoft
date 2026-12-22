import json
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path

from flask import Flask, abort, flash, g, redirect, render_template, request, session
from flask_wtf import CSRFProtect
from werkzeug.security import generate_password_hash

from identity import install, send_mail
from policy import authorize, load_policy

ROASTS = ("Light", "Medium", "Dark", "Decaf")
BEANS = [
    ("Yirgacheffe", "Light", "Jasmine, peach, bergamot", 1850),
    ("Sierra Azul", "Medium", "Cacao, almond, orange", 1600),
    ("Midnight", "Dark", "Molasses, dark chocolate, fig", 1750),
    ("Huila", "Decaf", "Caramel, apple, toasted pecan", 1900),
    ("Nyeri", "Light", "Blackcurrant, hibiscus, lime", 2100),
    ("Cerrado", "Medium", "Hazelnut, praline, honey", 1500),
    ("Sumatra", "Dark", "Cedar, spice, brown sugar", 1700),
    ("Antigua", "Medium", "Cherry, vanilla, milk chocolate", 1950),
]


def initialize(folder, demo=False):
    folder.mkdir(exist_ok=True, parents=True)
    key = folder / "secret"
    if not key.exists():
        with key.open("x") as f:
            f.write(secrets.token_hex(32))
    db = sqlite3.connect(folder / "shop.db")
    db.executescript(Path(__file__).with_name("schema.sql").read_text())
    if not db.execute("SELECT 1 FROM products").fetchone():
        db.executemany(
            "INSERT INTO products(name,roast,notes,price,stock) VALUES(?,?,?,?,30)",
            BEANS,
        )
    if demo:
        for admin, name in enumerate(("buyer", "admin")):
            email = name + "@secureshop.example"
            password = secrets.token_urlsafe(15)
            if db.execute(
                "INSERT OR IGNORE INTO users(email,name,pw,confirmed,admin) VALUES(?,?,?,1,?)",
                (email, name.title(), generate_password_hash(password), admin),
            ).rowcount:
                print(email, password, flush=True)
    db.commit()
    db.close()


def number(field, low, high):
    value = request.form.get(field, "")
    if not re.fullmatch("[0-9]{1,8}", value) or not low <= int(value) <= high:
        abort(400, f"Enter a whole number from {low} to {high} for {field}.")
    return int(value)


def field(key, limit=80):
    value = request.form.get(key, "").strip()
    if not 1 <= len(value) <= limit or not value.isprintable():
        abort(400, f"Check {key}. Use 1 to {limit} printable characters.")
    return value


def create_app(folder=None):
    app = Flask(__name__, instance_path=str(Path(folder).resolve()) if folder else None)
    root = Path(folder or app.instance_path)
    initialize(root)
    secure = os.getenv("SHOP_HTTPS") == "1"
    app.config.update(
        SECRET_KEY=(root / "secret").read_text(),
        MAX_CONTENT_LENGTH=65536,
        SESSION_COOKIE_NAME="secureshop_coffee",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=secure,
        SESSION_COOKIE_SAMESITE="Lax",
        TRUSTED_HOSTS=["localhost", "127.0.0.1"],
    )
    app.config["MAIL"] = bool(os.getenv("SHOP_SMTP_HOST"))
    app.config["ACCESS"] = load_policy(root)
    csrf = CSRFProtect(app)
    app.jinja_env.filters["money"] = lambda n: f"${n / 100:,.2f}"

    @app.before_request
    def load():
        if request.endpoint == "static":
            return
        g.db = sqlite3.connect(root / "shop.db", timeout=8)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
        if request.method == "POST":
            g.db.execute("BEGIN IMMEDIATE")
            if any(len(v) > 1 for _, v in request.form.lists()):
                abort(400, "Unexpected repeated field.")
        g.sid = session.get("sid")
        row = g.db.execute(
            "SELECT * FROM sessions WHERE sid=? AND expires>?", (g.sid, time.time())
        ).fetchone()
        g.state = json.loads(row["data"]) if row else {}
        g.user = (
            g.db.execute(
                "SELECT * FROM users WHERE id=? AND active AND confirmed", (row["uid"],)
            ).fetchone()
            if row and row["uid"]
            else None
        )
        if row and row["uid"] and not g.user:
            g.state = {}
            g.sid = None
        return authorize()

    @app.after_request
    def finish(r):
        if "db" in g:
            if r.status_code < 400 and request.method == "POST":
                if g.sid:
                    g.db.execute(
                        "UPDATE sessions SET data=? WHERE sid=?",
                        (json.dumps(g.state), g.sid),
                    )
                g.db.commit()
            else:
                g.db.rollback()
        r.headers.update(
            {
                "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Cache-Control": "no-store",
                "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            }
        )
        if secure:
            r.headers["Strict-Transport-Security"] = "max-age=31536000"
        return r

    @app.teardown_request
    def close(exc):
        if "db" in g:
            g.db.close()

    @app.context_processor
    def context():
        return {
            "roasts": ROASTS,
            "count": sum(g.get("state", {}).get("cart", {}).values()),
        }

    @app.errorhandler(Exception)
    def error(exc):
        from werkzeug.exceptions import HTTPException

        if isinstance(exc, HTTPException):
            return render_template("error.html", message=exc.description), exc.code
        if isinstance(exc, sqlite3.IntegrityError):
            return render_template(
                "error.html", message="That entry conflicts with an existing record."
            ), 409
        app.logger.exception("Request failed")
        return render_template(
            "error.html", message="Unable to complete this request. Please retry."
        ), 500

    install(app, csrf, field)

    @app.get("/")
    def home():
        q = request.args.get("q", "").strip()
        roast = request.args.get("roast", "")
        if len(q) > 80 or roast and roast not in ROASTS:
            abort(400)
        rows = g.db.execute(
            """SELECT * FROM products WHERE active AND (?='' OR roast=?)
                            AND instr(lower(name||' '||notes),lower(?))""",
            (roast, roast, q),
        ).fetchall()
        return render_template("home.html", products=rows, q=q, roast=roast)

    @app.get("/product/<int:pid>")
    def product(pid):
        p = g.db.execute(
            "SELECT * FROM products WHERE active AND id=?", (pid,)
        ).fetchone()
        if not p:
            abort(404)
        return render_template("product.html", p=p)

    @app.post("/add/<int:pid>")
    def add(pid):
        cart = g.state.setdefault("cart", {})
        qty = cart.get(str(pid), 0) + number("quantity", 1, 10)
        if (
            qty > 10
            or not g.db.execute(
                "SELECT 1 FROM products WHERE id=? AND active AND stock>=?", (pid, qty)
            ).fetchone()
        ):
            abort(409, "Check available stock. Maximum 10 bags per blend.")
        cart[str(pid)] = qty
        g.state.pop("quote", None)
        return redirect("/cart")

    @app.post("/newsletter")
    def newsletter():
        code = "BEAN" + secrets.token_hex(5).upper()
        inserted = g.db.execute(
            "INSERT OR IGNORE INTO coupons(code,percent,owner) VALUES(?,15,?)",
            (code, g.user["id"]),
        )
        if inserted.rowcount and app.config["MAIL"]:
            send_mail(
                g.user["email"],
                "Welcome to SecureShop",
                f"Your personal 15% coupon is {code}. Use it once at checkout.",
            )
        flash("Your newsletter offer is listed in your account.")
        return redirect("/account")

    def summary():
        items = []
        available = True
        for pid, qty in g.state.get("cart", {}).items():
            p = g.db.execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone()
            available &= bool(p["active"] and qty <= p["stock"])
            items.append(
                {"id": p["id"], "name": p["name"], "price": p["price"], "qty": qty}
            )
        subtotal = sum(i["price"] * i["qty"] for i in items)
        uid = g.user["id"]
        promo = g.db.execute(
            """SELECT * FROM coupons WHERE active AND code=? AND (owner IS NULL OR owner=?)
                              AND NOT EXISTS(SELECT 1 FROM orders WHERE buyer=? AND code=coupons.code)""",
            (g.state.get("code"), uid, uid),
        ).fetchone()
        discount = subtotal * promo["percent"] // 100 if promo else 0
        return {
            "items": items,
            "available": available,
            "subtotal": subtotal,
            "discount": discount,
            "total": subtotal - discount,
            "code": promo["code"] if promo else None,
        }

    @app.route("/cart", methods=["GET", "POST"])
    def cart():
        action = request.form.get("action") if request.method == "POST" else None
        basket = g.state.setdefault("cart", {})
        if action == "update":
            pid = field("id")
            if pid not in basket:
                abort(409)
            qty = number("quantity", 0, 10)
            if qty:
                basket[pid] = qty
            else:
                del basket[pid]
            g.state.pop("quote", None)
            return redirect("/cart")
        if action == "apply":
            g.state["code"] = request.form.get("code", "").strip().upper()
            if g.state["code"] and not summary()["code"]:
                abort(400, "Invalid, unavailable or already redeemed coupon.")
            g.state.pop("quote", None)
            return redirect("/cart")
        bill = summary()
        if action in ("review", "pay"):
            if (
                not bill["items"]
                or not bill["available"]
                or bill["total"] > g.user["credit"]
            ):
                abort(409, "Check stock and store credit before placing your order.")
            if action == "review":
                g.state["quote"] = {"token": secrets.token_urlsafe(), "bill": bill}
                return render_template(
                    "cart.html", review=g.state["quote"]["token"], **bill
                )
            quote = g.state.get("quote", {})
            if quote.get("bill") != bill or quote.get("token") != field("token"):
                abort(409, "Your cart changed. Review the current total again.")
            uid = g.user["id"]
            for i in bill["items"]:
                g.db.execute(
                    "UPDATE products SET stock=stock-? WHERE id=?", (i["qty"], i["id"])
                )
            g.db.execute(
                "UPDATE users SET credit=credit-? WHERE id=?", (bill["total"], uid)
            )
            oid = g.db.execute(
                "INSERT INTO orders(buyer,items,total,discount,code) VALUES(?,?,?,?,?)",
                (
                    uid,
                    json.dumps(bill["items"]),
                    bill["total"],
                    bill["discount"],
                    bill["code"],
                ),
            ).lastrowid
            for k in ("cart", "code", "quote"):
                g.state.pop(k, None)
            flash("Payment complete. Thank you for your order!")
            return redirect(f"/orders/{oid}")
        if request.method == "POST":
            abort(400)
        return render_template("cart.html", **bill)

    @app.get("/orders/<int:oid>")
    def receipt(oid):
        order = g.db.execute(
            "SELECT * FROM orders WHERE buyer=? AND id=?", (g.user["id"], oid)
        ).fetchone()
        if not order:
            abort(404)
        return render_template(
            "receipt.html", order=order, items=json.loads(order["items"])
        )

    @app.route("/account", methods=["GET", "POST"])
    def account():
        uid = g.user["id"]
        if request.method == "POST":
            g.db.execute(
                "UPDATE users SET name=?,address=? WHERE id=?",
                (field("name"), field("address", 160), uid),
            )
            flash("Profile saved.")
            return redirect("/account")
        return render_template(
            "account.html",
            orders=g.db.execute(
                "SELECT * FROM orders WHERE buyer=? ORDER BY id DESC", (uid,)
            ),
            offer=g.db.execute(
                """SELECT coupons.*, EXISTS(SELECT 1 FROM orders WHERE orders.code=coupons.code
                   AND orders.buyer=coupons.owner) AS redeemed FROM coupons WHERE owner=?""",
                (uid,),
            ).fetchone(),
        )

    @app.route("/admin", methods=["GET", "POST"])
    def admin():
        db = g.db.execute
        if request.method == "POST":
            action = field("action")
            if action == "user":
                uid = number("id", 1, 99999999)
                if uid == g.user["id"]:
                    abort(403)
                db("UPDATE users SET active=1-active WHERE id=? AND admin=0", (uid,))
                db(
                    "DELETE FROM sessions WHERE uid=? OR json_extract(data,'$.pending')=?",
                    (uid, uid),
                )
            elif action == "product":
                roast = field("roast")
                if roast not in ROASTS:
                    abort(400)
                values = (
                    field("name", 32),
                    roast,
                    field("notes"),
                    number("price", 1, 999999),
                    number("stock", 0, 99999),
                    int("active" in request.form),
                )
                if request.form.get("id"):
                    db(
                        "UPDATE products SET name=?,roast=?,notes=?,price=?,stock=?,active=? WHERE id=?",
                        values + (number("id", 1, 99999999),),
                    )
                else:
                    db(
                        "INSERT INTO products(name,roast,notes,price,stock,active) VALUES(?,?,?,?,?,?)",
                        values,
                    )
            elif action == "coupon":
                code = field("code", 24).upper()
                if not re.fullmatch("[A-Z0-9]{4,24}", code):
                    abort(400, "Use 4–24 letters or digits.")
                db(
                    """INSERT INTO coupons(code,percent,active) VALUES(?,?,?) ON CONFLICT(code)
                    DO UPDATE SET percent=excluded.percent, active=excluded.active""",
                    (code, number("percent", 1, 75), int("active" in request.form)),
                )
            else:
                abort(400)
            flash("Changes saved.")
            return redirect("/admin")
        return render_template(
            "admin.html",
            users=db("SELECT id,name,email,active,admin FROM users"),
            products=db("SELECT * FROM products"),
            coupons=db("SELECT * FROM coupons"),
            events=db(
                'SELECT email,risk,datetime(at,"unixepoch") AS stamp FROM events WHERE risk IS NOT NULL ORDER BY at DESC LIMIT 15'
            ),
        )

    return app


if __name__ == "__main__":
    import sys

    from waitress import serve

    if "--demo" in sys.argv:
        initialize(Path(__file__).parent / "instance", True)
    print("SecureShop  http://localhost:54321", flush=True)
    serve(create_app(), host="127.0.0.1", port=54321, ident="SecureShop")
