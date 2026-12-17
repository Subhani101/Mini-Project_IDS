"""Flask application entry point for the NIDS backend."""

import os
import sys
from pathlib import Path

from flask import Flask, jsonify
from flask_cors import CORS

# Allow running `python app.py` directly inside backend/
BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import config
import db
from routes.admin_routes import admin_bp
from routes.alerts_routes import alerts_bp, case_reports_bp, cases_bp
from routes.auth_routes import auth_bp
from routes.data_access_routes import data_access_bp
from routes.exports_routes import exports_bp
from routes.incidents_routes import incidents_bp
from routes.monitor_routes import monitor_bp
from routes.notifications_routes import notifications_bp
from routes.operations_routes import operations_bp
from routes.reports_routes import reports_bp
from routes.system_routes import system_bp


def create_app() -> Flask:
    config.validate_config()
    app = Flask(__name__)
    CORS(app, resources={r"/api/*": {"origins": config.CORS_ORIGINS}})
    db.init_db()

    @app.after_request
    def _security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        return response

    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(exports_bp)
    app.register_blueprint(incidents_bp)
    app.register_blueprint(data_access_bp)
    app.register_blueprint(notifications_bp)
    app.register_blueprint(operations_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(monitor_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(case_reports_bp)
    app.register_blueprint(cases_bp)
    app.register_blueprint(system_bp)

    @app.errorhandler(400)
    def handle_400(err):
        return jsonify({"error": "Bad request."}), 400

    @app.errorhandler(404)
    def handle_404(err):
        return jsonify({"error": "Resource not found."}), 404

    @app.errorhandler(405)
    def handle_405(err):
        return jsonify({"error": "Method not allowed."}), 405

    @app.errorhandler(500)
    def handle_500(err):
        return jsonify({"error": "Internal server error."}), 500

    return app


if __name__ == "__main__":
    app = create_app()
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", 5000))
    app.run(host=host, port=port, debug=False, threaded=True)
