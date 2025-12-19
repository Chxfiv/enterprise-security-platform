import re
from datetime import datetime
from io import BytesIO

from cryptography.fernet import Fernet
from flask import (
    Blueprint,
    Response,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from flask_login import current_user, login_required

from . import db
from .models import AuditLog, DlpPolicy, FirewallRule
from .security import role_required

main_bp = Blueprint("main", __name__)


@main_bp.route("/")
def home():
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))
    return redirect(url_for("auth.login"))


@main_bp.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", user=current_user)


@main_bp.route("/encrypt-ui")
@login_required
def encrypt_ui():
    return render_template("encrypt.html", user=current_user)


@main_bp.route("/dlp-ui")
@login_required
def dlp_ui():
    return render_template("dlp.html", user=current_user)


@main_bp.route("/firewall-ui")
@login_required
@role_required("admin")
def firewall_ui():
    return render_template("firewall.html", user=current_user)


@main_bp.route("/audit-ui")
@login_required
@role_required("admin")
def audit_ui():
    return render_template("audit.html", user=current_user)


@main_bp.route("/audit/logs")
@login_required
@role_required("admin")
def audit_logs():
    logs = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(50).all()
    data = [
        {
            "user": l.user_email,
            "action": l.action,
            "ip": l.ip,
            "time": l.created_at.isoformat(),
            "details": l.details,
        }
        for l in logs
    ]
    return jsonify(data)


@main_bp.route("/admin/firewall/test")
@login_required
@role_required("admin")
def firewall_test():
    source = request.args.get("source")
    destination = request.args.get("destination", "internal")
    port = request.args.get("port")
    protocol = request.args.get("protocol", "tcp")
    rule = (
        FirewallRule.query.filter_by(
            source=source, destination=destination, port=port, protocol=protocol
        ).first()
        or FirewallRule.query.filter_by(source="*", destination="*", port="*", protocol="*").first()
    )
    allowed = True if not rule else rule.action == "allow"
    _log("firewall_test", f"{source}->{destination}:{port}/{protocol} allowed={allowed}")
    return jsonify({"allowed": allowed, "matched_rule": rule.name if rule else None})


@main_bp.route("/data/encrypt", methods=["POST"])
@login_required
def encrypt_content():
    body = request.get_json(force=True, silent=True) or {}
    content = body.get("content", "")
    if not content:
        return jsonify({"error": "content required"}), 400
    key = current_app.config.get("SECURITY_ENCRYPTION_KEY") or Fernet.generate_key()
    f = Fernet(key)
    token = f.encrypt(content.encode())
    _log("encrypt", "content encrypted")
    return jsonify({"ciphertext": token.decode(), "key": key.decode()})


@main_bp.route("/data/decrypt", methods=["POST"])
@login_required
def decrypt_content():
    body = request.get_json(force=True, silent=True) or {}
    token = body.get("ciphertext", "").encode()
    key = body.get("key", "").encode()
    if not token or not key:
        return jsonify({"error": "ciphertext and key required"}), 400
    f = Fernet(key)
    plaintext = f.decrypt(token).decode()
    _log("decrypt", "content decrypted")
    return jsonify({"plaintext": plaintext})


@main_bp.route("/dlp/check", methods=["POST"])
@login_required
def dlp_check():
    body = request.get_json(force=True, silent=True) or {}
    content = body.get("content", "")
    policies = DlpPolicy.query.filter_by(is_active=True).all()
    hits = []
    for p in policies:
        if re.search(p.pattern, content):
            hits.append({"policy": p.name, "description": p.description})
    blocked = len(hits) > 0
    _log("dlp_check", f"blocked={blocked}")
    return jsonify({"blocked": blocked, "hits": hits})


@main_bp.route("/files/encrypt", methods=["POST"])
@login_required
def file_encrypt():
    uploaded = request.files.get("file")
    if not uploaded:
        return jsonify({"error": "file required"}), 400
    key = current_app.config.get("SECURITY_ENCRYPTION_KEY") or Fernet.generate_key()
    f = Fernet(key)
    ciphertext = f.encrypt(uploaded.read())
    _log("file_encrypt", f"file={uploaded.filename}")
    return send_file(
        BytesIO(ciphertext),
        mimetype="application/octet-stream",
        download_name=f"{uploaded.filename}.enc",
        as_attachment=True,
    )


def _log(action: str, details: str = ""):
    entry = AuditLog(
        user_email=current_user.email if current_user.is_authenticated else "anon",
        action=action,
        ip=request.remote_addr,
        created_at=datetime.utcnow(),
        details=details,
    )
    db.session.add(entry)
    db.session.commit()

