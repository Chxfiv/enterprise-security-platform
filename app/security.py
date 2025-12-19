import functools
import random
import string
from typing import Callable

import requests
from flask import abort, current_app, flash, request
from flask_login import current_user


def generate_otp(length: int = 6) -> str:
    return "".join(random.choices(string.digits, k=length))


def send_otp_email(email: str, otp: str) -> None:
    # Prefer EmailJS if configured; otherwise fallback to console logging.
    cfg = current_app.config
    service_id = cfg.get("EMAILJS_SERVICE_ID")
    template_id = cfg.get("EMAILJS_TEMPLATE_ID")
    public_key = cfg.get("EMAILJS_PUBLIC_KEY")
    private_key = cfg.get("EMAILJS_PRIVATE_KEY")

    if service_id and template_id and public_key and private_key:
        try:
            resp = requests.post(
                "https://api.emailjs.com/api/v1.0/email/send",
                json={
                    "service_id": service_id,
                    "template_id": template_id,
                    "user_id": public_key,
                    "accessToken": private_key,
                    "template_params": {
                        "to_email": email,
                        "otp": otp,
                        "product": "Enterprise Security Platform",
                    },
                },
                timeout=8,
            )
            resp.raise_for_status()
            current_app.logger.info("OTP sent via EmailJS to %s", email)
            return
        except Exception as exc:
            current_app.logger.warning("EmailJS send failed: %s", exc)

    # Fallback to console (demo mode)
    current_app.logger.info("Sending OTP %s to %s (console fallback)", otp, email)
    print(f"[OTP] Send to {email}: {otp}")


def role_required(role: str) -> Callable:
    def decorator(func: Callable):
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            if not current_user.is_authenticated:
                return abort(401)
            if current_user.role != role:
                flash("Insufficient privileges", "warning")
                return abort(403)
            return func(*args, **kwargs)

        return wrapper

    return decorator

