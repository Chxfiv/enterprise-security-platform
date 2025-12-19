import logging
from datetime import datetime

from flask import Flask, g, request
from flask_bcrypt import Bcrypt
from flask_login import LoginManager, current_user
from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy

from .config import Config

db = SQLAlchemy()
bcrypt = Bcrypt()
login_manager = LoginManager()
migrate = Migrate()


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config())

    db.init_app(app)
    bcrypt.init_app(app)
    login_manager.init_app(app)
    migrate.init_app(app, db)

    login_manager.login_view = "auth.login"
    login_manager.login_message_category = "info"

    from .auth import auth_bp
    from .routes import main_bp

    app.register_blueprint(auth_bp, url_prefix="/auth")
    app.register_blueprint(main_bp)

    @app.before_request
    def set_request_context():
        g.request_started_at = datetime.utcnow()

    @app.after_request
    def log_request(response):
        duration = None
        if getattr(g, "request_started_at", None):
            duration = (datetime.utcnow() - g.request_started_at).total_seconds()
        app.logger.info(
            "%s %s %s %s user=%s duration=%s",
            request.method,
            request.path,
            response.status_code,
            request.remote_addr,
            current_user.get_id() if current_user.is_authenticated else "anon",
            duration,
        )
        return response

    handler = logging.StreamHandler()
    handler.setLevel(logging.INFO)
    app.logger.addHandler(handler)

    with app.app_context():
        from . import models  # noqa: F401
        _ensure_admin_seed()

    return app


def _ensure_admin_seed():
    from .models import User

    db.create_all()
    if not User.query.filter_by(email="admin@example.com").first():
        admin = User(email="admin@example.com", role="admin", name="Admin")
        admin.set_password("Admin@123")
        db.session.add(admin)
        db.session.commit()

