"""Example plugin: a custom page, an API and a health check."""
import os

from flask import Blueprint, jsonify

from ..config import CFG  # plugins load as app.modules.<name>, so relative imports work like in built-in modules

bp = Blueprint("hello", __name__, url_prefix="/api/hello")  # optional, without it you only get checks/hooks


@bp.get("/")
def index():
    return jsonify(greeting=CFG["hello"]["greeting"], load=os.getloadavg())


def checks():
    load = os.getloadavg()[0]
    return [dict(id="hello.load", group="Hello plugin", name="System load", status="ok" if load < (os.cpu_count() or 1) * 2 else "warn",
                 message=f"Load {load:.2f}")]
