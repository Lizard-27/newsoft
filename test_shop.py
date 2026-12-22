import io
import json
import re
import smtplib
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import pyotp

from policy import MEMBERS, PUBLIC, context_allowed, load_policy
from shop import create_app


class Store(unittest.TestCase):
    def setUp(self):
        env = patch.dict("os.environ", SHOP_HTTPS="", SHOP_SAML="", SHOP_SMTP_HOST="")
        env.start()
        self.addCleanup(env.stop)
        self.folder = tempfile.TemporaryDirectory(dir=".")
        self.addCleanup(self.folder.cleanup)
        root = Path(self.folder.name)
        self.app = create_app(root)
        self.c = self.app.test_client()
        self.db = sqlite3.connect(root / "shop.db")
        self.addCleanup(self.db.close)
        self.email = "test@secureshop.example"
        self.password = "sample test password"
        self.register()

    def post(self, path, **fields):
        page = self.c.get("/login", follow_redirects=True)
        csrf = re.search(rb'name="csrf_token" value="([^"]+)"', page.data)[1].decode()
        return self.c.post(path, data=dict(fields, csrf_token=csrf))

    def start(self, path):
        output = io.StringIO()
        with redirect_stdout(output):
            r = self.post(
                path, name="Customer", email=self.email, password=self.password
            )
        self.assertEqual(r.location, "/verify")
        return output.getvalue().strip().split()[-1]

    def register(self):
        code = self.start("/register")
        self.assertEqual(self.c.get("/account").location, "/login")
        self.assertEqual(self.post("/verify", code=code).location, "/account")

    def one(self, sql):
        return self.db.execute(sql).fetchone()[0]

    def review(self):
        r = self.post("/cart", action="review")
        self.assertEqual(r.status_code, 200)
        return re.search(rb'name="token" value="([^"]+)"', r.data)[1].decode()

    def test_storefront(self):
        for path in [
            "/",
            "/product/1",
            "/cart",
            "/account",
            "/?roast=Dark",
            "/?q=peach",
        ]:
            self.assertEqual(self.c.get(path).status_code, 200)
        self.assertNotIn(b"Midnight", self.c.get("/?q=peach").data)
        self.assertEqual(self.c.get("/product/999").status_code, 404)
        self.post("/add/1", quantity=1)
        self.post("/cart", action="update", id=1, quantity=3)
        self.assertIn(b"$55.50", self.c.get("/cart").data)
        self.post("/cart", action="update", id=1, quantity=0)
        self.assertIn(b"empty", self.c.get("/cart").data)

    def test_credit_coupon_receipt(self):
        self.post("/newsletter")
        self.post("/newsletter")
        self.assertEqual(self.one("SELECT count(*) FROM coupons"), 1)
        coupon = self.one("SELECT code FROM coupons")
        self.post("/add/1", quantity=2, price=1)
        self.post("/cart", action="apply", code=coupon)
        self.post("/cart", action="apply", code=coupon)
        token = self.review()
        pay = {"action": "pay", "token": token, "total": 0}
        self.assertEqual(self.post("/cart", **pay).location, "/orders/1")
        self.assertEqual(self.one("SELECT credit FROM users"), 6855)
        self.assertEqual(self.one("SELECT stock FROM products WHERE id=1"), 28)
        self.assertIn(b"$31.45", self.c.get("/orders/1").data)
        self.assertIn(b"/orders/1", self.c.get("/account").data)
        self.assertEqual(self.post("/cart", **pay).status_code, 409)
        self.assertEqual(self.one("SELECT count(*) FROM orders"), 1)
        self.assertEqual(
            self.post("/cart", action="apply", code=coupon).status_code, 400
        )
        self.post("/logout")
        self.email = "other@secureshop.example"
        self.register()
        self.assertEqual(self.c.get("/orders/1").status_code, 404)
        self.assertEqual(
            self.post("/cart", action="apply", code=coupon).status_code, 400
        )

    def test_checkout_boundaries(self):
        for n in ("0", "-1", "1.2", "11", "999999999999"):
            self.assertEqual(self.post("/add/1", quantity=n).status_code, 400)
        self.post("/add/1", quantity=9)
        self.assertEqual(self.post("/cart", action="review").status_code, 409)
        self.post("/cart", action="update", id=1, quantity=1)
        self.assertEqual(
            self.post("/cart", action="pay", token="missing").status_code, 409
        )
        token = self.review()
        self.db.execute("UPDATE products SET price=999 WHERE id=1")
        self.db.commit()
        self.assertEqual(self.post("/cart", action="pay", token=token).status_code, 409)
        self.assertEqual(self.one("SELECT credit FROM users"), 10000)

    def test_admin(self):
        self.assertEqual(self.c.get("/admin").status_code, 403)
        self.assertEqual(self.post("/admin", action="user", id=1).status_code, 403)
        self.db.execute("UPDATE users SET admin=1")
        self.db.commit()
        self.assertEqual(self.c.get("/admin").status_code, 200)
        self.post(
            "/admin",
            action="product",
            name="Test coffee",
            roast="Light",
            price=300,
            notes="Tea",
            stock=2,
            active="on",
        )
        self.assertIn(b"Test coffee", self.c.get("/").data)
        self.post("/admin", action="coupon", code="SAMPLE", percent=20, active="on")
        self.assertIn(b"SAMPLE", self.c.get("/admin").data)
        other = self.c
        self.c = self.app.test_client()
        self.email = "other@secureshop.example"
        self.register()
        self.c, other = other, self.c
        self.assertEqual(self.post("/admin", action="user", id=2).status_code, 302)
        self.assertEqual(other.get("/account").location, "/login")

    def test_browser_controls(self):
        self.assertEqual(self.c.post("/newsletter").status_code, 400)
        self.assertEqual(self.c.get("/newsletter").status_code, 405)
        self.assertEqual(self.c.get("/sso").status_code, 404)
        self.assertEqual(self.c.post("/acs").status_code, 404)
        self.post("/account", name="<b>customer</b>", address="New address", admin="1")
        page = self.c.get("/account")
        self.assertIn(b"&lt;b&gt;customer", page.data)
        self.assertIn(b"New address", page.data)
        self.assertEqual(self.one("SELECT admin FROM users"), 0)
        self.assertIn("frame-ancestors 'none'", page.headers["Content-Security-Policy"])
        self.assertEqual(page.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(self.c.get("/?q=O%27Connor").status_code, 200)
        self.post("/logout")
        self.assertEqual(
            self.post(
                "/register",
                name="Long",
                email="a" * 70 + "@example.org",
                password=self.password,
            ).status_code,
            400,
        )

    def test_challenge_limit(self):
        self.post("/logout")
        code = self.start("/login")
        for i in range(5):
            r = self.post("/verify", code="000000" if code != "000000" else "111111")
        self.assertEqual(r.location, "/login")
        self.assertEqual(self.post("/verify", code=code).status_code, 403)
        self.assertEqual(self.c.get("/account").location, "/login")

    def test_key_and_totp(self):
        r = self.post("/security", password=self.password)
        seed = re.search(rb"<code>([^<]+)", r.data)[1].decode()
        code = pyotp.TOTP(seed).now()
        self.assertEqual(self.post("/security", code=code).location, "/account")
        self.post("/logout")
        self.post("/login", email=self.email, password=self.password)
        self.assertEqual(self.post("/verify", code=code).location, "/verify")
        self.db.execute("UPDATE users SET last_step=-1")
        self.db.commit()
        self.assertEqual(
            self.post("/verify", code=pyotp.TOTP(seed).now()).location, "/account"
        )
        self.assertEqual(self.post("/key", password=self.password).status_code, 403)
        self.app.config["SERVER_NAME"] = "localhost:54321"
        self.assertIn("challenge", self.post("/key", password=self.password).json)

    def test_behavior(self):
        self.db.executemany(
            "INSERT INTO events VALUES(?,'127.0.0.1',strftime('%s','now'),?,'Routine')",
            [(self.email, i) for i in range(95, 101)],
        )
        self.db.commit()
        self.post("/logout")
        output = io.StringIO()
        with redirect_stdout(output):
            self.post("/login", email=self.email, password=self.password, rhythm="800")
        self.post("/verify", code=output.getvalue().strip().split()[-1])
        self.assertIn(b"Unusual typing interval", self.c.get("/account").data)

    def test_simultaneous_payment(self):
        self.post("/add/2", quantity=1)
        token = self.review()
        csrf = re.search(
            rb'name="csrf_token" value="([^"]+)"', self.c.get("/cart").data
        )[1].decode()
        name = self.app.config["SESSION_COOKIE_NAME"]
        cookie = self.c.get_cookie(name).value

        def pay(_):
            client = self.app.test_client()
            client.set_cookie(name, cookie)
            return client.post(
                "/cart", data={"csrf_token": csrf, "token": token, "action": "pay"}
            ).status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(pay, range(2))), [302, 409])
        self.assertEqual(self.one("SELECT count(*) FROM orders"), 1)
        self.assertEqual(self.one("SELECT credit FROM users"), 8400)

    def test_session_expiry(self):
        self.db.execute("UPDATE sessions SET expires=0")
        self.db.commit()
        self.assertEqual(self.c.get("/account").location, "/login")
        self.assertEqual(self.post("/newsletter").location, "/login")
        self.assertEqual(self.one("SELECT count(*) FROM coupons"), 0)

    def test_policy_boundaries(self):
        sample = Path("access.example.json").read_text()
        path = Path(self.folder.name) / "access.json"
        path.write_text(sample)
        policy = load_policy(path.parent)
        peer = "127.0.0.1"
        self.assertTrue(context_allowed(policy, peer, 8))
        self.assertTrue(context_allowed(policy, peer, 17))
        self.assertFalse(context_allowed(policy, peer, 18))
        self.assertFalse(context_allowed(policy, "192.0.2.1", 12))
        policy["sites"][peer] = [35, 32]
        self.assertFalse(context_allowed(policy, peer, 12))
        self.app.config["ACCESS"] = policy
        self.assertEqual(self.c.get("/account").status_code, 403)
        self.assertEqual(self.c.get("/").status_code, 200)
        self.assertEqual(self.post("/logout").location, "/")
        self.assertEqual(self.c.get("/login").status_code, 403)
        bad = json.loads(sample)
        bad["hours"] = [16, 10]
        path.write_text(json.dumps(bad))
        with self.assertRaises(ValueError):
            load_policy(path.parent)

    def test_policy_inventory(self):
        names = {rule.endpoint for rule in self.app.url_map.iter_rules()}
        self.assertEqual(names - (PUBLIC | MEMBERS), set())
        self.assertTrue(MEMBERS.issubset(names))
        self.post("/logout")
        for path in ["/account", "/orders/1", "/cart", "/admin"]:
            self.assertEqual(self.c.get(path).location, "/login")

    def test_admin_revokes_pending(self):
        self.db.execute("UPDATE users SET admin=1")
        self.db.commit()
        admin = self.c
        self.c = self.app.test_client()
        self.email = "queued@secureshop.example"
        code = self.start("/register")
        customer = self.c
        self.c = admin
        for _ in range(2):
            self.assertEqual(self.post("/admin", action="user", id=2).status_code, 302)
        self.c = customer
        self.assertEqual(self.post("/verify", code=code).status_code, 403)
        self.assertEqual(self.c.get("/account").location, "/login")

    def test_coupon_replacement(self):
        self.db.executemany(
            "INSERT INTO coupons(code,percent) VALUES(?,?)",
            [("FIRST", 10), ("SECOND", 20)],
        )
        self.db.commit()
        self.post("/add/2", quantity=1)
        for code, total in [
            ("FIRST", "14.40"),
            ("SECOND", "12.80"),
            ("FIRST", "14.40"),
        ]:
            self.post("/cart", action="apply", code=code)
            self.assertIn(("$" + total).encode(), self.c.get("/cart").data)
        token = self.review()
        self.db.execute("UPDATE coupons SET active=0")
        self.db.commit()
        self.assertEqual(self.post("/cart", action="pay", token=token).status_code, 409)
        self.assertEqual(self.one("SELECT count(*) FROM orders"), 0)

    def test_atomic_rollback(self):
        self.post("/add/2", quantity=1)
        token = self.review()
        self.db.execute(
            "CREATE TRIGGER stop_order BEFORE INSERT ON orders BEGIN SELECT RAISE(ABORT,'test interruption'); END"
        )
        self.db.commit()
        self.assertEqual(self.post("/cart", action="pay", token=token).status_code, 409)
        self.assertEqual(self.one("SELECT stock FROM products WHERE id=2"), 30)
        self.assertEqual(self.one("SELECT credit FROM users"), 10000)
        self.assertEqual(self.one("SELECT count(*) FROM orders"), 0)
        self.assertIn(b"$16.00", self.c.get("/cart").data)

    @patch.dict(
        "os.environ",
        SHOP_SMTP_HOST="mail.example.org",
        SHOP_SMTP_USER="store@example.org",
        SHOP_SMTP_PASSWORD="fixture",
    )
    @patch("identity.smtplib.SMTP_SSL")
    def test_mail_delivery(self, transport):
        self.app.config["MAIL"] = True
        mail = transport.return_value.__enter__.return_value.send_message
        mail.side_effect = smtplib.SMTPException()
        self.assertEqual(self.post("/newsletter").status_code, 503)
        self.assertEqual(self.one("SELECT count(*) FROM coupons"), 0)
        mail.side_effect = None
        self.post("/newsletter")
        self.post("/newsletter")
        self.assertEqual(mail.call_count, 2)
        message = mail.call_args.args[0]
        self.assertEqual(message["To"], self.email)
        self.assertIn(self.one("SELECT code FROM coupons"), message.get_content())
        self.post("/logout")
        self.post("/login", email=self.email, password=self.password)
        self.assertIn("Your code is", mail.call_args.args[0].get_content())

    def test_network_notice(self):
        self.db.execute("UPDATE events SET ip='192.0.2.10' WHERE risk IS NOT NULL")
        self.db.commit()
        self.post("/logout")
        self.post("/verify", code=self.start("/login"))
        self.assertIn(b"Network changed", self.c.get("/account").data)

    def test_response_headers(self):
        for path in [
            "/",
            "/account",
            "/admin",
            "/cart",
            "/product/1",
            "/orders/1",
            "/static/style.css",
        ]:
            response = self.c.get(path)
            with self.subTest(path=path):
                self.assertIn(
                    "default-src 'self'", response.headers["Content-Security-Policy"]
                )
                self.assertEqual(response.headers["X-Frame-Options"], "DENY")
                self.assertEqual(response.headers["Cache-Control"], "no-store")
                self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
                self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
                response.close()
