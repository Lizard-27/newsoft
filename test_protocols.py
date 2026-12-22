"""Local interoperability fixtures. All keys are ephemeral and confined to test databases."""

import base64
import datetime as dt
import hashlib
import io
import json
import re
import secrets
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from onelogin.saml2.utils import OneLogin_Saml2_Utils
from werkzeug.security import generate_password_hash

from shop import create_app

HOST = "localhost:54321"
SP = "https://" + HOST
IDP = "https://idp.example.org"
EMAIL = "case@secureshop.example"


def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Protocols(unittest.TestCase):
    def setUp(self):
        env = patch.dict("os.environ", SHOP_SAML="", SHOP_HTTPS="", SHOP_SMTP_HOST="")
        env.start()
        self.addCleanup(env.stop)
        folder = tempfile.TemporaryDirectory(dir=".")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.app = create_app(self.root)
        self.password = secrets.token_urlsafe()
        self.db = sqlite3.connect(self.root / "shop.db")
        self.addCleanup(self.db.close)
        self.db.execute(
            "INSERT INTO users(email,name,pw,confirmed,subject) VALUES(?,?,?,1,?)",
            (EMAIL, "Tester", generate_password_hash(self.password), "customer-1"),
        )
        self.db.commit()
        self.base = "http://" + HOST
        self.c = self.app.test_client()

    def post(self, url, fields, as_json=False):
        page = self.c.get("/login", base_url=self.base, follow_redirects=True)
        token = re.search(rb'name="csrf_token" value="([^"]+)"', page.data)[1].decode()
        return self.c.post(
            url,
            base_url=self.base,
            headers={"Referer": self.base + "/login", "X-CSRFToken": token},
            **({"json": fields} if as_json else {"data": fields}),
        )

    def test_passkey_roundtrip(self):
        key = ec.generate_private_key(ec.SECP256R1())
        pt = key.public_key().public_numbers()
        cose = cbor2.dumps(
            {
                1: 2,
                3: -7,
                -1: 1,
                -2: pt.x.to_bytes(32, "big"),
                -3: pt.y.to_bytes(32, "big"),
            }
        )
        handle = secrets.token_bytes(32)
        rp = hashlib.sha256(b"localhost").digest()
        with redirect_stdout(io.StringIO()) as out:
            self.post("/login", {"email": EMAIL, "password": self.password})
        self.assertEqual(
            self.post("/verify", {"code": out.getvalue().split()[-1]}).location,
            "/account",
        )
        opts = self.post("/key", {"password": self.password}).json

        def client(kind, opts):
            return json.dumps(
                {
                    "type": "webauthn." + kind,
                    "challenge": opts["challenge"],
                    "origin": self.base,
                }
            ).encode()

        attested = (
            rp
            + bytes([69])
            + bytes(4)
            + bytes(16)
            + len(handle).to_bytes(2, "big")
            + handle
            + cose
        )
        attestation = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": attested})
        credential = {
            "type": "public-key",
            "id": encode(handle),
            "rawId": encode(handle),
            "response": {
                "clientDataJSON": encode(client("create", opts)),
                "attestationObject": encode(attestation),
            },
        }
        self.assertEqual(self.post("/key", credential, True).json, {"ok": True})
        self.post("/logout", {})
        with redirect_stdout(io.StringIO()):
            self.post("/login", {"email": EMAIL, "password": self.password})
        options = self.post("/second", {}).json
        data = client("get", options)
        auth = rp + bytes([5]) + (1).to_bytes(4, "big")
        signature = key.sign(
            auth + hashlib.sha256(data).digest(), ec.ECDSA(hashes.SHA256())
        )
        credential["response"] = {
            "clientDataJSON": encode(data),
            "authenticatorData": encode(auth),
            "signature": encode(signature),
        }
        self.assertEqual(self.post("/second", credential, True).json, {"ok": True})
        self.assertEqual(self.c.get("/account", base_url=self.base).status_code, 200)
        self.assertEqual(self.db.execute("SELECT counter FROM users").fetchone()[0], 1)

    def test_signed_local_federation(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name(
            [x509.NameAttribute(x509.NameOID.COMMON_NAME, "Local fixture")]
        )
        now = dt.datetime.now(dt.UTC)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=2))
            .not_valid_after(now + dt.timedelta(hours=1))
            .sign(key, hashes.SHA256())
        )
        pem = serialization.Encoding.PEM
        cert_text = cert.public_bytes(pem).decode()
        private = key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ).decode()
        config = {
            "sp": {
                "entityId": SP + "/metadata",
                "assertionConsumerService": {"url": SP + "/acs"},
            },
            "idp": {
                "entityId": IDP,
                "singleSignOnService": {"url": IDP + "/sso"},
                "x509cert": cert_text,
            },
        }
        (self.root / "saml.json").write_text(json.dumps(config))
        with patch.dict("os.environ", SHOP_SAML="1", SHOP_HTTPS="1"):
            self.app = create_app(self.root)
        self.c = self.app.test_client()
        self.base = SP
        self.assertEqual(self.c.get("/metadata", base_url=SP).status_code, 200)

        def stamp(offset):
            return (now + dt.timedelta(seconds=offset)).strftime("%Y-%m-%dT%H:%M:%SZ")

        def response(audience):
            r = self.post("/sso", {})
            self.assertEqual(r.status_code, 303)
            rid = json.loads(
                self.db.execute(
                    "SELECT data FROM sessions ORDER BY rowid DESC LIMIT 1"
                ).fetchone()[0]
            )["saml"]
            assertion = f"""<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_localAssertion" Version="2.0" IssueInstant="{stamp(0)}">
<saml:Issuer>{IDP}</saml:Issuer>
<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">customer-1</saml:NameID>
<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="{rid}" Recipient="{SP}/acs" NotOnOrAfter="{stamp(120)}"/></saml:SubjectConfirmation></saml:Subject>
<saml:Conditions NotBefore="{stamp(-60)}" NotOnOrAfter="{stamp(120)}"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>
<saml:AuthnStatement AuthnInstant="{stamp(0)}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>
<saml:AttributeStatement><saml:Attribute Name="department"><saml:AttributeValue>Local</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>"""
            signed = OneLogin_Saml2_Utils.add_sign(
                assertion, private, cert_text
            ).decode()
            xml = f"""<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_localResponse" Version="2.0" IssueInstant="{stamp(0)}" Destination="{SP}/acs" InResponseTo="{rid}">
<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{signed}</samlp:Response>"""
            return self.c.post(
                "/acs",
                base_url=SP,
                data={"SAMLResponse": base64.b64encode(xml.encode()).decode()},
            )

        self.assertEqual(response(SP + "/different").status_code, 403)
        self.assertEqual(response(SP + "/metadata").location, "/account")
        self.assertEqual(self.c.get("/account", base_url=SP).status_code, 200)
        self.post("/logout", {})
        self.assertEqual(response(SP + "/metadata").status_code, 403)
