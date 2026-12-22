# SecureShop · CET431

A local coffee store built with Python 3.12, Flask and SQLite. Prices and balances are simulated USD. No payment gateway or shipment service is connected. Subscription saves an account-bound coupon. Optional SMTP sends a welcome email with the code.

## Run on Windows

Double-click **Start SecureShop.cmd** in this folder. Keep that terminal open. Once the address appears, open [localhost:54321](http://localhost:54321). The project uses a separate port because 5000 was occupied. For a fresh copy, install Python 3.12 with pip and allow downloads from PyPI. Equivalent PowerShell commands follow.

```powershell
python -m venv .venv
python -m pip --python .venv install -r requirements.txt
.\.venv\Scripts\python.exe shop.py --demo
```

| Test account | Sign-in email | Password |
|---|---|---|
| Customer | buyer@secureshop.example | Random, printed once on first demo launch |
| Administrator | admin@secureshop.example | Separate random password printed at creation |

Save both passwords privately. Enter the latest six-digit code from the terminal after the password. To test registration choose **Sign in → Create an account**, use a fictional email and a new 12–128 character test password. New accounts receive $100 of demo credit. Console codes simulate an inbox and cannot prove mailbox ownership. Only run locally with synthetic data. Stop with Ctrl+C. On restart, accounts, stock and orders persist. For a fresh demo, stop the app and rename the private instance folder to a backup **outside the repository** before restarting. Do not commit that backup.

## One-page architecture

The browser receives server-rendered Jinja pages, local CSS, SVG and a small JS file for WebAuthn and aggregate typing intervals. Waitress listens on IPv4 loopback. Flask-WTF checks CSRF before request handling. The signed browser cookie carries a random session handle, CSRF state and short notices. Cart contents, pending verification state and the checkout quote stay in SQLite.

| Component | Responsibility |
|---|---|
| shop.py | App factory, form validation, session lookup, catalogue, cart, pricing, receipts and admin |
| policy.py | Route allowlists, staff role checks and optional site and hour restrictions |
| identity.py | Account confirmation, password verification, session rotation, OTP, WebAuthn and anomaly notices |
| federation.py | Optional SAML service provider for pre-linked customers |
| schema.sql | Users, products, private or public coupons, immutable order snapshots, sessions, sign-in events and SAML replay records |
| templates/ and static/ | Forms, responsive UI, original artwork and browser credential calls |
| test_shop.py and test_protocols.py | Integration checks using temporary databases and Flask clients |

Each POST acquires a SQLite write transaction before session and account lookup. Payment reconstructs the bill, requires the session's reviewed quote and checks credit and stock. Order insertion, stock changes, credit debit and cart clearing commit together. Errors roll back. Receipts query by both order ID and buyer ID. Admin can disable customers, edit or hide products and manage coupon rates and availability. Existing receipts retain the original item names and prices.

## Verification and presentation

```powershell
.\.venv\Scripts\python.exe -m unittest -v
.\.venv\Scripts\bandit.exe shop.py identity.py policy.py federation.py
```

Open the [nine-page design and coverage report](docs/Security-Design.pdf) and the [evidence report](docs/Attack-Evidence.pdf). See [evidence](docs/evidence.md), [team report worksheet](docs/red-team.md) and [demo guide](docs/demo.md). The repository is a generated starting implementation. Review and adapt it, disclose assistance as required, and preserve each member's own commits. No student activity or external testing is represented as complete.

The local suite has 20 tests. The two tests in test_protocols.py generate temporary identities and exercise real library verification without contacting an IdP or using a physical device. OneLogin may print Python datetime deprecation warnings. For an independent installation of the two custom lint rules, use the following commands from this folder.

```powershell
python -m venv .quality
python -m pip --python .quality install semgrep==1.190.0
.\.quality\Scripts\semgrep.exe scan --metrics=off --disable-version-check --config rules.yml shop.py identity.py policy.py federation.py
```

## Optional integrations

- To enable access restrictions for the demo, copy access.example.json to instance/access.json and restart. Replace the illustrative location with a verified site map and choose local hours. The example allows 08:00 inclusive to 18:00 exclusive. Unlisted peers are denied. Public product browsing and logout stay available. Rename the file and restart to return to advisory mode. Only the server's peer address is used. Do not rely on this mapping behind an unconfigured proxy.
- When SAML is configured, the service-provider metadata endpoint is /metadata. The test fixture demonstrates the expected settings using a transient certificate. Never deploy its keys or identifiers.

- Under **Account → Sign-in security**, use a disposable account to set up an authenticator with the manual key. Wait for the next 30-second code after enrollment. There is no self-service recovery. A registered passkey can satisfy the second step on a compatible browser at localhost. Console codes remain an alternative until TOTP enrollment.
- To deliver real confirmation codes instead of terminal output, supply SHOP_SMTP_HOST, SHOP_SMTP_USER (sender address) and SHOP_SMTP_PASSWORD as private environment variables. This uses SMTP over TLS on port 465. Test only with accounts you control. The sample .example addresses cannot receive mail.
- SAML is off by default. The optional integration requires a trusted HTTPS deployment at https://localhost:54321 with a WSGI server reporting HTTPS, SHOP_HTTPS=1, SHOP_SAML=1 and instance/saml.json in the OneLogin settings format. Configure SP entityId and POST ACS at /acs, trusted IdP entityId, HTTPS SSO service and pinned x509cert. Provision a unique persistent NameID in users.subject for a confirmed customer using trusted offline administration. Require MFA at the IdP. The ordinary launcher serves plain HTTP and is unsuitable for SSO. Validate this setup with the course IdP before claiming coverage.
- Never publish the local demo. Protect instance/ including the signing key, database, authenticator seeds and pending codes. Use independent secrets, managed storage, HTTPS, mail delivery and a recovery process before any deployment.

## Sources and attribution

Course materials supplied by the user, CET431 Fall 2026 project brief and Labs 1–5, 7–9, informed the requirements and scenarios. No Lab 6 file was supplied. Source and original illustrations were generated with OpenAI Codex. Dependencies and versions are recorded in requirements.txt.

[Flask and Jinja](https://flask.palletsprojects.com/) · [Werkzeug](https://werkzeug.palletsprojects.com/) · [Flask-WTF](https://flask-wtf.readthedocs.io/) · [SQLite](https://sqlite.org/) · [Waitress](https://docs.pylonsproject.org/projects/waitress/) · [email-validator](https://pypi.org/project/email-validator/) · [PyOTP](https://pyauth.github.io/pyotp/) · [WebAuthn](https://github.com/duo-labs/py_webauthn) · [OneLogin](https://github.com/SAML-Toolkits/python3-saml) · [Bandit](https://bandit.readthedocs.io/) · [Ruff](https://docs.astral.sh/ruff/) · [Semgrep](https://semgrep.dev/) · [cryptography](https://cryptography.io/) · [cbor2](https://pypi.org/project/cbor2/) · [ReportLab](https://www.reportlab.com/).

## Phase 2 checklist

See [Phase 2 handoff](docs/phase2.md) for remaining course evidence. On Windows, double-click **Check SecureShop.cmd** after setup to reproduce the developer checks. Semgrep runs when its separate environment is installed.
