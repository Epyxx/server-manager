import importlib
import logging
import os

from flask import Flask, jsonify, send_from_directory

from . import auth, health, plugins
from .config import CFG

MODULES = ["system", "services", "jobs", "logs", "configfiles", "dashboard", "apache", "nginx", "certs", "mail", "docker",
           "firewall", "minecraft", "media", "medialib", "mediaconvert", "hwhealth", "updates", "mcupgrade", "vulns", "fail2ban", "weblogs", "scanblock", "settings"]


def create_app():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    static = os.path.join(os.path.dirname(__file__), "static")
    app = Flask(__name__, static_folder=None)
    plugins.load_all()
    auth.init_app(app)
    app.register_blueprint(auth.bp)
    for name in MODULES:
        try:
            mod = importlib.import_module(f"app.modules.{name}")
        except ModuleNotFoundError as e:
            if e.name == f"app.modules.{name}":
                logging.getLogger("app").warning("Module %s not found, skipping", name)
                continue
            raise
        app.register_blueprint(mod.bp)

    plugins.register_blueprints(app)

    @app.get("/plugins.js")
    def plugin_scripts():
        resp = app.response_class(plugins.scripts_js(), mimetype="text/javascript")
        resp.headers["Cache-Control"] = "no-cache"
        return resp

    @app.get("/locales.js")
    def locales_js():
        d = os.path.join(static, "locales")
        parts = []
        for n in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            if n.endswith(".js"):
                with open(os.path.join(d, n), encoding="utf-8") as f:
                    parts.append(f.read())
        resp = app.response_class("\n".join(parts), mimetype="text/javascript")
        resp.headers["Cache-Control"] = "no-cache"
        return resp

    @app.get("/")
    def index():
        return send_from_directory(static, "index.html")

    @app.get("/static/<path:p>")
    def assets(p):
        resp = send_from_directory(static, p)
        resp.headers["Cache-Control"] = "no-cache"
        return resp

    @app.errorhandler(404)
    def nf(e):
        return jsonify(error="Not found"), 404

    @app.errorhandler(Exception)
    def err(e):
        from werkzeug.exceptions import HTTPException
        if isinstance(e, HTTPException):
            return jsonify(error=e.description), e.code
        logging.getLogger("app").exception("Unhandled error")
        return jsonify(error=f"Internal error: {type(e).__name__}: {e}"), 500

    if os.environ.get("SM_NO_BG") != "1":
        health.start_monitor()
    return app
