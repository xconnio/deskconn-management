import base64
import hashlib
import hmac
import logging
import os
from datetime import datetime, timedelta, timezone

from dotenv import load_dotenv
from xconn.async_client import AsyncSession
from xconn.exception import ApplicationError
from xconn.types import CallDetails

from deskconn.share import uris

load_dotenv()

log = logging.getLogger(__name__)

CLOUD_REALM = "com.deskconn"

ROLE_CRYPTOSIGN_USER = "user:cryptosign"
ROLE_ROUTER = "xconnio:deskconn:router"
# Holders of a public link, on com.deskconn and on the sender's machine realm (ticket login).
ROLE_SHARE_GUEST = "share:guest"
# The anonymous login the share site (and `desk auth login`) start with, on com.deskconn.
ROLE_ANONYMOUS_CLI = "xconnio:deskconn:app:cli"
# A machine's daemon on com.deskconn.
ROLE_DESKTOP = "xconnio:deskconn:desktop:{authid}"

TOPIC_SHARE_REVOKE = "com.deskconn.desktop.{machine_id}.share.revoke"

SHARE_URL = os.getenv("DESKCONN_SHARE_URL", "https://share.deskconn.com").rstrip("/")
# How long the share site has to redeem a sign-in code.
SIGN_IN_TTL = timedelta(minutes=2)
PROCEDURE_ADD_PRINCIPAL = "com.deskconn.account.share.principal.add"
DEFAULT_TTL = timedelta(days=7)
# The latest a share may end, from now.
MAX_TTL = timedelta(days=365)
# Expired and revoked shares are kept this long (owners see them in share.list), then deleted
# when their owner next creates a share.
PURGE_AFTER = timedelta(days=90)
# Shares a user may have not yet expired or revoked.
MAX_ACTIVE_SHARES = 1000

# Machine access roles that may share the machine's files.
SHARING_ROLES = ("owner", "admin")

STATUS_AVAILABLE = "available"
STATUS_ERRORS = {
    "revoked": uris.ERROR_SHARE_REVOKED,
    "not_yet": uris.ERROR_SHARE_NOT_YET_AVAILABLE,
    "expired": uris.ERROR_SHARE_EXPIRED,
    "exhausted": uris.ERROR_SHARE_EXHAUSTED,
}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def hash_ticket(ticket: str) -> str:
    return hashlib.sha256(ticket.encode()).hexdigest()


def ticket_matches(ticket: str, stored_hash: str) -> bool:
    return hmac.compare_digest(hash_ticket(ticket), stored_hash)


def pkce_challenge(verifier: str) -> str:
    """base64url(sha256(verifier)), unpadded: what the share site sends before signing in."""
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def verifier_matches(verifier: str, challenge: str) -> bool:
    return hmac.compare_digest(pkce_challenge(verifier), challenge)


def share_status(share, now: datetime, owner_can_share: bool = True) -> str:
    """'available', or why a download can't start now. A share whose owner may no longer share
    from the machine counts as revoked."""
    if share.revoked_at is not None or not owner_can_share:
        return "revoked"
    if share.not_before is not None and now < share.not_before:
        return "not_yet"
    if now >= share.not_after:
        return "expired"
    if share.max_downloads is not None and share.downloads >= share.max_downloads:
        return "exhausted"
    return STATUS_AVAILABLE


def share_link(share_id: str) -> str:
    """A named share's link. Public links carry a token only the sharer has."""
    return f"{SHARE_URL}/s/{share_id}"


def machine_authid(details: CallDetails) -> str:
    """The caller's machine authid, when the caller is a machine's daemon."""
    if details.authid is None or details.authrole != ROLE_DESKTOP.format(authid=details.authid):
        raise ApplicationError(uris.ERROR_USER_NOT_AUTHORIZED, "Only a machine's daemon may call this")

    return details.authid


async def machine_online(session: AsyncSession, machine_authid: str) -> bool | None:
    """Whether the machine's daemon is connected; None if the router couldn't say."""
    try:
        reply = await session.call("wamp.session.count").args([ROLE_DESKTOP.format(authid=machine_authid)])
        return reply.args[0] > 0
    except Exception:
        return None


async def publish_to_machine(session: AsyncSession, topic: str, machine_authid: str, *args) -> None:
    """Publishes topic to the machine, logging a failure: it catches up at its next sync."""
    uri = topic.format(machine_id=machine_authid)
    try:
        await session.publish(uri).args(*args).options(acknowledge=True)
    except Exception:
        log.exception("couldn't publish %s", uri)
