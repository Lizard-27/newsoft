"""Access checks for a single store. Peer locations come only from operator data."""

import json
import math
import time
from ipaddress import ip_address

from flask import abort, current_app, flash, g, redirect, request

PUBLIC = frozenset(
    {
        "static",
        "home",
        "product",
        "login",
        "verify",
        "logout",
        "second",
        "sso",
        "acs",
        "metadata",
    }
)
MEMBERS = frozenset(
    {"account", "cart", "add", "newsletter", "receipt", "security", "key", "admin"}
)


def distance_km(point, origin):
    lat, lon = map(math.radians, point)
    home, other = map(math.radians, origin)
    a = (
        math.sin((lat - home) / 2) ** 2
        + math.cos(lat) * math.cos(home) * math.sin((lon - other) / 2) ** 2
    )
    return 12742 * math.asin(math.sqrt(min(1, max(0, a))))


def load_policy(root):
    path = root / "access.json"
    if not path.is_file():
        return None
    data = json.loads(path.read_text())
    start, end = data["hours"]
    if not all(type(n) is int for n in (start, end)) or not 0 <= start < end <= 24:
        raise ValueError("Expected a nonempty local-hour interval within one day")
    if not 0 < data["radius_km"] <= 20020:
        raise ValueError("Invalid site radius")
    sites = {str(ip_address(k)): v for k, v in data["sites"].items()}
    for lat, lon in [data["center"], *sites.values()]:
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            raise ValueError("Invalid site coordinates")
    data["sites"] = sites
    return data


def context_allowed(policy, peer, hour):
    if policy is None:
        return True
    start, end = policy["hours"]
    point = policy["sites"].get(peer)
    return bool(
        point
        and start <= hour < end
        and distance_km(point, policy["center"]) <= policy["radius_km"]
    )


def authorize():
    endpoint = request.endpoint
    if endpoint is None:
        return None
    if endpoint in MEMBERS:
        if not g.user:
            flash("Sign in to continue.")
            return redirect("/login")
        if endpoint == "admin" and not g.user["admin"]:
            abort(403)
    elif endpoint not in PUBLIC:
        abort(403)
    restricted = endpoint in MEMBERS or endpoint in {
        "sso",
        "acs",
        "login",
        "verify",
        "second",
    }
    if restricted and not context_allowed(
        current_app.config["ACCESS"], request.remote_addr, time.localtime().tm_hour
    ):
        abort(403, "This network or time is outside the store's access policy.")
    return None
