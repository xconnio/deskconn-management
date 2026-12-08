import os
import base64
import secrets
import hashlib
from datetime import datetime, timezone, timedelta

import resend
from dotenv import load_dotenv

load_dotenv()

EMAIL_FROM = "Deskconn <noreply@deskconn.com>"
# Aliases of the Resend templates defined in deskconn/email_templates.py
EMAIL_TEMPLATE_VERIFICATION_CODE = "deskconn-verification-code"
EMAIL_TEMPLATE_DESKTOP_INVITE = "deskconn-desktop-invite"
CLI_LOGIN_TTL_SECONDS = 600
CLI_LOGIN_POLL_INTERVAL_SECONDS = 3
CLI_LOGIN_URL = os.getenv("DESKCONN_CLI_LOGIN_URL", "https://web.deskconn.com/cli/authorize")

X_DEBUG = os.getenv("X_DEBUG", "false").lower() in ("true", "1", "yes", "on")

RESEND_API_KEY = os.getenv("RESEND_API_KEY", None)
if not X_DEBUG:
    if RESEND_API_KEY is None or RESEND_API_KEY == "":
        raise ValueError("'RESEND_API_KEY' missing in environment variables.")
    resend.api_key = RESEND_API_KEY


def utcnow():
    return datetime.now(timezone.utc)


def cli_login_expires_at() -> datetime:
    return utcnow() + timedelta(seconds=CLI_LOGIN_TTL_SECONDS)


def generate_device_code() -> str:
    return secrets.token_urlsafe(32)


def hash_device_code(device_code: str) -> str:
    return hashlib.sha256(device_code.encode()).hexdigest()


def generate_user_code() -> str:
    # Base32 has no 0, 1, 8 or 9, so nothing in it reads like O, I or B when compared by eye.
    code = base64.b32encode(secrets.token_bytes(5)).decode()
    return f"{code[:4]}-{code[4:]}"


def normalize_user_code(user_code: str) -> str:
    code = user_code.strip().upper().replace("-", "")
    return f"{code[:4]}-{code[4:]}"


def send_user_verification_email(user_email: str, code: str) -> None:
    send_template_email(user_email, EMAIL_TEMPLATE_VERIFICATION_CODE, {"CODE": code})


def send_desktop_invite_email(inviter: str, invitee: str, desktop_name: str, role: str) -> None:
    send_template_email(
        invitee, EMAIL_TEMPLATE_DESKTOP_INVITE, {"INVITER": inviter, "DESKTOP_NAME": desktop_name, "ROLE": role}
    )


def send_template_email(to: str, template: str, variables: dict[str, str | int]) -> None:
    params: resend.Emails.SendParams = {
        "from": EMAIL_FROM,
        "to": [to],
        "template": {"id": template, "variables": variables},
    }

    send_email(params)


def send_email(params: resend.Emails.SendParams) -> None:
    if X_DEBUG:
        print("-------------------------------------")
        print(f"[X_DEBUG] {params['template']['id']} email to {params['to']}: {params['template']['variables']}")
        print("-------------------------------------")
        return
    resend.Emails.send(params)
