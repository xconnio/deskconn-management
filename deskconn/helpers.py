import logging
import os
import base64
import secrets
import hashlib
import threading
from typing import Tuple, Any
from datetime import datetime, timezone, timedelta

import resend
from dotenv import load_dotenv
from xconn.exception import ApplicationError
from xconn.async_client import AsyncSession
from xconn.messages import call as protocol_call

from deskconn import uris

load_dotenv()

log = logging.getLogger(__name__)

# PBKDF2 iterations for passwords set from now on. Each user's are stored with their password
# (User.password_iterations), as clients derive the key with them on each password login; those
# set before have LEGACY_ITERATIONS until they're changed.
ITERATIONS = 600_000
LEGACY_ITERATIONS = 1000
KEY_LENGTH = 32

# A user's role on the system realm (com.deskconn), by how they authenticated. On a
# desktop realm they get ROLE_USER_DESKTOP instead.
ROLE_CRA_USER = "user:cra"
ROLE_CRYPTOSIGN_USER = "user:cryptosign"
# A user's role on a desktop realm is user:<their access role> (user:owner, user:admin or
# user:member). The router uses it to keep app management to owners and admins.
ROLE_USER_DESKTOP = "user:{role}"
ROLE_DESKTOP = "xconnio:deskconn:desktop:{authid}"
# A recipient of a share on a desktop, there only to download it (deskconn-share).
ROLE_SHARE_GUEST = "share:guest"
# The share site's key on com.deskconn: it may only look up shares (deskconn-share).
ROLE_SHARE_USER = "user:share"
OTP_LENGTH = 6
OTP_EXPIRY_MINUTES = 5
OTP_COOLDOWN_SECONDS = 60
OTP_MAX_SENDS_PER_WINDOW = 3
OTP_SEND_WINDOW_MINUTES = 60
OTP_MAX_VERIFY_ATTEMPTS = 5
OTP_PURPOSE_VERIFY = "verify"
OTP_PURPOSE_LOGIN = "login"
OTP_PURPOSE_PASSWORD_RESET = "password_reset"
EMAIL_FROM = "Deskconn <noreply@deskconn.com>"
# Aliases of the Resend templates defined in deskconn/email_templates.py
EMAIL_TEMPLATE_VERIFICATION_CODE = "deskconn-verification-code"
EMAIL_TEMPLATE_DESKTOP_INVITE = "deskconn-desktop-invite"
CLI_LOGIN_TTL_SECONDS = 600
CLI_LOGIN_POLL_INTERVAL_SECONDS = 3
CLI_LOGIN_URL = os.getenv("DESKCONN_CLI_LOGIN_URL", "https://web.deskconn.com/cli/authorize")

CLOUD_REALM = "com.deskconn"
TOPIC_DESKTOP_DETACH = "com.deskconn.desktop.{machine_id}.detach"
# Registered by each desktop on the cloud realm: shows a notification, taking title and body,
# and data as a kwarg.
PROCEDURE_DESKTOP_NOTIFY = "com.deskconn.desktop.{machine_id}.notify"
RPC_KILL_SESSION = "wamp.session.kill_by_authid"
TOPIC_KEY_ADD = "com.deskconn.desktop.{machine_id}.key.add"
TOPIC_KEY_REMOVE = "com.deskconn.desktop.{machine_id}.key.remove"
TOPIC_ACCESS_REVOKE = "com.deskconn.desktop.{machine_id}.access.revoke"
TOPIC_ACCESS_ROLE = "com.deskconn.desktop.{machine_id}.access.role"
TOPIC_SHARE_REVOKE = "com.deskconn.desktop.{machine_id}.share.revoke"

X_DEBUG = os.getenv("X_DEBUG", "false").lower() in ("true", "1", "yes", "on")

RESEND_API_KEY = os.getenv("RESEND_API_KEY", None)
if not X_DEBUG:
    if RESEND_API_KEY is None or RESEND_API_KEY == "":
        raise ValueError("'RESEND_API_KEY' missing in environment variables.")
    resend.api_key = RESEND_API_KEY


def parse_review_accounts(value: str) -> dict[str, str]:
    """Parses 'email:code,email:code' into {email: code}."""
    accounts = {}
    for entry in value.split(","):
        entry = entry.strip()
        if entry == "":
            continue

        email, sep, code = entry.rpartition(":")
        if sep == "" or email == "" or not code.isdigit() or len(code) != OTP_LENGTH:
            raise ValueError(f"'DESKCONN_REVIEW_ACCOUNTS' entry {entry!r} must be email:<{OTP_LENGTH} digit code>")
        accounts[email] = code

    return accounts


# Accounts that sign in with a fixed code instead of an emailed one, for app store reviewers
# who cannot receive the account's email.
REVIEW_ACCOUNTS = parse_review_accounts(os.getenv("DESKCONN_REVIEW_ACCOUNTS", ""))


def utcnow():
    return datetime.now(timezone.utc)


def hash_password_and_generate_salt(password: str) -> Tuple[str, str]:
    salt = generate_salt()

    return hash_password(password, salt), salt


def hash_password(password: str, salt: str, iterations: int = ITERATIONS) -> str:
    return protocol_call("cra_derive", salt, password, iterations, KEY_LENGTH).decode()


def verify_password(password: str, salt: str, hashed_password: str, iterations: int = ITERATIONS) -> bool:
    return hash_password(password, salt, iterations) == hashed_password


def generate_salt(length: int = 16) -> str:
    salt_bytes = os.urandom(length)

    return base64.b64encode(salt_bytes).decode("utf-8")


def generate_email_otp() -> str:
    return f"{secrets.randbelow(10**OTP_LENGTH):0{OTP_LENGTH}d}"


def hash_otp(otp: str) -> str:
    return hashlib.sha256(otp.encode()).hexdigest()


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


def otp_expiry_time() -> datetime:
    return datetime.now(timezone.utc) + timedelta(minutes=OTP_EXPIRY_MINUTES)


def generate_and_send_otp(email: str) -> Tuple[str, datetime]:
    otp = generate_email_otp()
    otp_hash = hash_otp(otp)
    otp_expires_at = otp_expiry_time()
    send_user_verification_email(email, otp)

    return otp_hash, otp_expires_at


def verify_email_otp(
    stored_hash: str | None,
    expires_at: datetime | None,
    provided_code: str,
    stored_purpose: str | None,
    expected_purpose: str,
) -> bool:
    if stored_purpose != expected_purpose:
        return False

    if stored_hash is None or expires_at is None:
        return False

    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    if utcnow() > expires_at:
        return False

    return hash_otp(provided_code) == stored_hash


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

    thread = threading.Thread(target=send_email, args=(params,))
    thread.start()


def send_email(params: resend.Emails.SendParams) -> None:
    if X_DEBUG:
        print("-------------------------------------")
        print(f"[X_DEBUG] {params['template']['id']} email to {params['to']}: {params['template']['variables']}")
        print("-------------------------------------")
        return
    try:
        resend.Emails.send(params)
    except Exception as e:
        print("Failed to send email, reason:", e)


async def call_cloud_router_rpc(session: AsyncSession, uri: str, args: list[Any], error_message: str) -> None:
    try:
        await session.call(uri).args(*args)
    except ApplicationError as app_err:
        raise ApplicationError(uris.ERROR_INTERNAL_ERROR, f"{error_message}. Error is: {app_err.args}")
    except Exception as err:
        raise ApplicationError(uris.ERROR_INTERNAL_ERROR, str(err))


async def call_desktop_notify(session: AsyncSession, machine_id: str, title: str, body: str, email: str) -> str | None:
    """Shows a notification on the desktop, and returns why it wasn't reached, or None if it was."""
    try:
        await (
            session.call(PROCEDURE_DESKTOP_NOTIFY.format(machine_id=machine_id))
            .args(title, body)
            .kwargs(data={"sender": email})
        )
    except ApplicationError as app_err:
        if app_err.uri == uris.ERROR_NO_SUCH_PROCEDURE:
            return "offline"
        # Just the URI: the details are the desktop's own.
        return app_err.uri
    except Exception:
        return "error"
    return None


async def publish_to_machines(session: AsyncSession, topic: str, notices: list[tuple[str, Any]]) -> None:
    """Publishes topic to each (machine authid, args), logging the ones that fail."""
    for machine_id, args in notices:
        uri = topic.format(machine_id=machine_id)
        try:
            await session.publish(uri).args(args).options(acknowledge=True)
        except Exception:
            log.exception("couldn't publish %s", uri)
