"""Optional, SP-initiated SSO for pre-linked customers only."""

import json
from pathlib import Path

from flask import abort, g, redirect, request
from onelogin.saml2.auth import OneLogin_Saml2_Auth


def configure(app, csrf, rotate):
    if not app.config["SESSION_COOKIE_SECURE"]:
        raise RuntimeError("SAML requires HTTPS")
    app.config["SESSION_COOKIE_SAMESITE"] = "None"
    settings = json.loads((Path(app.instance_path) / "saml.json").read_text())
    settings.update(strict=True, debug=False)
    settings.setdefault("security", {}).update(
        wantAssertionsSigned=True,
        wantXMLValidation=True,
        rejectUnsolicitedResponsesWithInResponseTo=True,
    )

    def client():
        if not request.is_secure or request.host != "localhost:54321":
            abort(403)
        return OneLogin_Saml2_Auth(
            {
                "https": "on",
                "http_host": request.host,
                "script_name": request.path,
                "get_data": request.args.copy(),
                "post_data": request.form.copy(),
            },
            settings,
        )

    @app.get("/metadata")
    def metadata():
        sp = client().get_settings()
        xml = sp.get_sp_metadata()
        if sp.validate_metadata(xml):
            abort(503)
        return xml, 200, {"Content-Type": "application/samlmetadata+xml"}

    @app.post("/sso")
    def sso():
        auth = client()
        url = auth.login()
        rotate(saml=auth.get_last_request_id())
        return redirect(url, 303)

    @app.post("/acs")
    @csrf.exempt
    def acs():
        rid = g.state.get("saml")
        if not rid:
            abort(403)
        auth = client()
        auth.process_response(request_id=rid)
        if (
            auth.get_errors()
            or not auth.is_authenticated()
            or auth.get_last_response_in_response_to() != rid
        ):
            abort(403)
        uid = g.db.execute(
            "SELECT id FROM users WHERE subject=? AND active AND confirmed AND admin=0",
            (auth.get_nameid(),),
        ).fetchone()
        aid = auth.get_last_assertion_id()
        if (
            not uid
            or not aid
            or not g.db.execute(
                "INSERT OR IGNORE INTO assertions VALUES(?)", (aid,)
            ).rowcount
        ):
            abort(403)
        rotate(uid[0])
        return redirect("/account")
