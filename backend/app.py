"""Flask application entry point for the NIDS backend."""

import os
import sys
from pathlib import Path

from flask import Flask
from flask_cors import CORS

# Allow running `python app.py` directly inside backend/
BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import db
from routes.alerts_routes import alerts_bp
from routes.auth_routes import auth_bp
from routes.monitor_routes import monitor_bp
from routes.system_routes import system_bp


def create_app() -> Flask:
    app = Flask(__name__)
    CORS(app, resources={r"/api/*": {"origins": "*"}})
    db.init_db()

    app.register_blueprint(auth_bp)
    app.register_blueprint(monitor_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(system_bp)
    return app


app = create_app()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="127.0.0.1", port=port, debug=False, threaded=True)
