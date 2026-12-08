from __future__ import annotations

from typing import Annotated

from pydantic import (
    AfterValidator,
    AliasPath,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    PlainSerializer,
    StringConstraints,
    computed_field,
)
from pydantic.networks import validate_email

from deskconn.share import helpers, models

DateTimeStr = Annotated[AwareDatetime, PlainSerializer(lambda v: v.isoformat(), return_type=str)]
# 16 random bytes, base64url without padding.
ShareId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{22}$")]
Sha256Hex = Annotated[str, StringConstraints(to_lower=True, pattern=r"^[0-9a-f]{64}$")]
# base64url(sha256(verifier)), unpadded: a PKCE challenge.
Challenge = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{43}$")]
# An Ed25519 public key, hex.
PublicKeyHex = Annotated[str, StringConstraints(to_lower=True, pattern=r"^[0-9a-f]{64}$")]


def bare_email(value: str) -> str:
    """A bare email, lowercased as the router's accounts have them."""
    _, email = validate_email(value)
    if email.lower() != value.lower():
        raise ValueError("give a bare email address, like bob@example.com")
    return value.lower()


Email = Annotated[str, AfterValidator(bare_email)]


class ShareCreate(BaseModel):
    id: ShareId
    desktop_authid: str
    content_type: models.ContentType
    # As the machine has it: a folder's name is how it's browsed, spaces and all.
    name: Annotated[str, StringConstraints(min_length=1, max_length=255)]
    size: int | None = Field(None, ge=0)
    # Named users only; without any the share is public, and needs auth_token_hash.
    recipients: list[Email] = Field(default_factory=list, max_length=50)
    auth_token_hash: Sha256Hex | None = None
    not_before: AwareDatetime | None = None
    # Defaults to 7 days after not_before, or after now.
    not_after: AwareDatetime | None = None
    # None: unlimited, except for secrets, which default to 1.
    max_downloads: int | None = Field(None, ge=1)


class ShareView(BaseModel):
    """A share as a database row gives it, with its link and status worked out."""

    model_config = ConfigDict(from_attributes=True, use_enum_values=True)

    id: str
    content_type: models.ContentType
    name: str
    size: int | None
    not_before: DateTimeStr | None
    not_after: DateTimeStr
    max_downloads: int | None
    downloads: int
    # Set by the share queries: whether the owner may still share from the machine.
    owner_can_share: bool = Field(True, exclude=True)

    @computed_field
    def link(self) -> str | None:
        """Only for shares to named users: a public link carries a token we never had."""
        return helpers.share_link(self.id) if self.recipients else None

    @computed_field
    def share_url(self) -> str:
        """The share site's address, for the sharer to build a public link on (its token is theirs)."""
        return helpers.SHARE_URL

    @computed_field
    def status(self) -> str:
        return helpers.share_status(self, helpers.utcnow(), self.owner_can_share)


class ShareGet(ShareView):
    """A share as its owner sees it."""

    desktop_name: str = Field(validation_alias=AliasPath("desktop", "name"))
    recipients: list[str]
    created_at: DateTimeStr
    revoked_at: DateTimeStr | None


class ShareInfo(ShareView):
    """What a recipient sees before downloading."""

    sender_name: str = Field(validation_alias=AliasPath("owner", "name"))
    sender_email: str = Field(validation_alias=AliasPath("owner", "email"))
    # The realm to join for share.open, and the key that signs the machine's key exchange.
    realm: str = Field(validation_alias=AliasPath("desktop", "realm"))
    machine_public_key: str = Field(validation_alias=AliasPath("desktop", "public_key"))
    # A named recipient's login to the machine's realm (the ticket's role is share:guest).
    guest_authid: str | None = None
    guest_ticket: str | None = None
    # Needed for the link and status, not shown to recipients.
    recipients: list[str] = Field(exclude=True)
    revoked_at: DateTimeStr | None = Field(exclude=True)


class ShareGuestLogin(BaseModel):
    """share.verify's answer to the router."""

    model_config = ConfigDict(from_attributes=True)

    authid: str
    authrole: str


class ShareAuthorize(BaseModel):
    """share.authorize's call, from the share's machine: share_id and recipient positionally."""

    share_id: str
    # The downloader's authid on the machine realm.
    recipient: str
    # For a named share, the key the downloader signed with: over a direct connection to the
    # machine the authid is only claimed.
    client_key: PublicKeyHex | None = None


class ShareAuthorized(BaseModel):
    """share.authorize's answer: download is this download's number, for share.release."""

    model_config = ConfigDict(from_attributes=True)

    recipient_keys: list[str]
    download: int
    # A download limit: no thumbnails, which would show a one-time image for free.
    limited: bool


class SignInAuthorize(BaseModel):
    challenge: Challenge


class SignInCode(BaseModel):
    """share.signin.authorize's answer: the code the web app sends back to the share site."""

    model_config = ConfigDict(from_attributes=True)

    code: str


class SignInRedeem(BaseModel):
    code: str
    verifier: Annotated[str, StringConstraints(min_length=43, max_length=128)]
    public_key: PublicKeyHex


class SignInRedeemed(BaseModel):
    """share.signin.redeem's answer: the share site's key is now the user's login, until expires_at."""

    model_config = ConfigDict(from_attributes=True)

    authid: str
    # None: never.
    expires_at: str | None
