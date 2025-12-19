from datetime import datetime

from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user

from . import db
from .models import AuditLog, User
from .security import generate_otp, send_otp_email

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "user")
        if not name or not email or not password:
            flash("Name, email and password required", "danger")
            return redirect(url_for("auth.register"))
        if User.query.filter_by(email=email).first():
            flash("User already exists", "warning")
            return redirect(url_for("auth.register"))
        user = User(email=email, role=role, name=name)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        _log_action(user.email, "register", request.remote_addr, "user registered")
        flash("Registration successful. Please login.", "success")
        return redirect(url_for("auth.login"))
    return render_template("register.html")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").lower()
        password = request.form.get("password", "")
        user = User.query.filter_by(email=email).first()
        if not user or not user.check_password(password):
            flash("Invalid credentials. Use admin@example.com / Admin@123 or a registered user.", "danger")
            return redirect(url_for("auth.login"))
        otp = generate_otp()
        user.set_otp(otp)
        db.session.commit()
        send_otp_email(email, otp)
        session["pending_user_id"] = user.id
        # For demo: also show OTP in UI so it's easy to test without real email.
        flash(f"OTP sent (demo code): {otp}", "info")
        return redirect(url_for("auth.verify_otp"))
    return render_template("login.html")


@auth_bp.route("/verify", methods=["GET", "POST"])
def verify_otp():
    pending_id = session.get("pending_user_id")
    if not pending_id:
        flash("No pending login", "warning")
        return redirect(url_for("auth.login"))
    user = User.query.get(pending_id)
    if request.method == "POST":
        code = request.form.get("otp", "")
        if user and user.otp_valid(code):
            login_user(user)
            session.pop("pending_user_id", None)
            user.otp_code = None
            user.otp_expires_at = None
            db.session.commit()
            _log_action(user.email, "login", request.remote_addr, "MFA success")
            return redirect(url_for("main.dashboard"))
        flash("Invalid or expired OTP", "danger")
    return render_template("verify.html")


@auth_bp.route("/logout")
@login_required
def logout():
    _log_action(current_user.email, "logout", request.remote_addr, "user logout")
    logout_user()
    return redirect(url_for("auth.login"))


def _log_action(user_email: str, action: str, ip: str, details: str = ""):
    entry = AuditLog(
        user_email=user_email, action=action, ip=ip, details=details, created_at=datetime.utcnow()
    )
    db.session.add(entry)
    db.session.commit()


