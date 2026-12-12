import base64
import functools
import hashlib
import hmac
import os
from datetime import datetime, timedelta, timezone

from dotenv import load_dotenv
from xconn.exception import ApplicationError
from xconn.types import CallDetails

from deskconn import router
from deskconn.share import uris

load_dotenv()

ROLE_CRYPTOSIGN_USER = "user:cryptosign"
# A share's recipient on the sender's machine realm (ticket login).
ROLE_SHARE_GUEST = "share:guest"
# The anonymous login the share site (and `desk auth login`) start with, on com.deskconn.
ROLE_ANONYMOUS_CLI = "xconnio:deskconn:app:cli"
# A machine's daemon, on its own realm.
ROLE_MACHINE = "resource"

SHARE_URL = os.getenv("DESKCONN_SHARE_URL", "https://share.deskconn.com").rstrip("/")
# How long the share site has to redeem a sign-in code.
SIGN_IN_TTL = timedelta(minutes=2)
# What the share site's key is called among the account's keys.
SHARE_SITE_KEY_NAME = "Deskconn Share"
# The share site's key signs in with this role: it may only look up shares (the router's config).
ROLE_SHARE_SITE = "user:share"
# How long a named recipient has to join the machine's realm with its ticket.
RECIPIENT_TICKET_TTL = timedelta(minutes=10)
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
    """The machine whose daemon made this call, which the router forwarded from its realm."""
    forward_for = details.get("forward_for") if details.authrole == router.ROLE else None
    caller = forward_for[0] if isinstance(forward_for, list) and forward_for else None
    if not isinstance(caller, dict) or caller.get("authrole") != ROLE_MACHINE or not caller.get("authid"):
        raise ApplicationError(uris.ERROR_USER_NOT_AUTHORIZED, "Only a machine's daemon may call this")

    return caller["authid"]


# A named recipient joins the machine's realm as <share id>.<hash of its email>: no email can be
# a guest's authid, so the router never mistakes the guest for the account.
def recipient_authid(share_id: str, email: str) -> str:
    return f"{share_id}.{hashlib.sha256(email.encode()).hexdigest()[:32]}"


def share_of(authid: str) -> str:
    """The share a guest's authid names, or a public link's share id itself."""
    return authid.partition(".")[0]


@functools.cache
def ticket_key() -> bytes:
    """Signs named recipients' tickets: from the service's key, so they survive a restart. Read on
    first use, so migrations run without it."""
    return hashlib.sha256(
        b"deskconn-share-recipient-ticket" + os.environ["DESKCONN_ACCOUNT_PRIVATE_KEY"].encode()
    ).digest()


def recipient_ticket(authid: str, realm: str, now: datetime) -> str:
    expires = int((now + RECIPIENT_TICKET_TTL).timestamp())
    return f"{expires}.{_ticket_mac(authid, realm, expires)}"


def recipient_ticket_valid(ticket: str, authid: str, realm: str, now: datetime) -> bool:
    expires, _, mac = ticket.partition(".")
    if not expires.isdigit() or int(expires) <= now.timestamp():
        return False
    return hmac.compare_digest(mac, _ticket_mac(authid, realm, int(expires)))


def _ticket_mac(authid: str, realm: str, expires: int) -> str:
    digest = hmac.new(ticket_key(), f"{authid}\n{realm}\n{expires}".encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
