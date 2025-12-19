from datetime import datetime, timedelta

from flask_login import UserMixin

from . import bcrypt, db, login_manager
from .config import Config


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150))
    email = db.Column(db.String(255), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(50), default="user")
    mfa_secret = db.Column(db.String(255))
    otp_code = db.Column(db.String(6))
    otp_expires_at = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password: str) -> None:
        self.password_hash = bcrypt.generate_password_hash(password).decode()

    def check_password(self, password: str) -> bool:
        return bcrypt.check_password_hash(self.password_hash, password)

    def set_otp(self, code: str) -> None:
        self.otp_code = code
        self.otp_expires_at = datetime.utcnow() + timedelta(
            seconds=Config.OTP_EXPIRY_SECONDS
        )

    def otp_valid(self, code: str) -> bool:
        return (
            self.otp_code
            and self.otp_expires_at
            and datetime.utcnow() <= self.otp_expires_at
            and self.otp_code == code
        )


class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_email = db.Column(db.String(255))
    action = db.Column(db.String(255))
    ip = db.Column(db.String(64))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    details = db.Column(db.Text)


class FirewallRule(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    source = db.Column(db.String(64))
    destination = db.Column(db.String(64))
    port = db.Column(db.String(16))
    protocol = db.Column(db.String(16))
    action = db.Column(db.String(16), default="allow")  # allow/deny


class DlpPolicy(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    pattern = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text)
    is_active = db.Column(db.Boolean, default=True)


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

