from __future__ import annotations

import re
from typing import Annotated, Literal
from datetime import datetime, timezone
from dateutil.relativedelta import relativedelta

from pydantic import AfterValidator, BaseModel, ConfigDict, UUID4, PlainSerializer, StringConstraints, Field, EmailStr

from deskconn import helpers, models

# serialize UUID as string for JSON responses
UUIDStr = Annotated[UUID4, PlainSerializer(lambda v: str(v), return_type=str)]

DateTimeStr = Annotated[datetime, PlainSerializer(lambda v: v.isoformat(), return_type=str)]
PublicKeyHex = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        to_lower=True,
        min_length=64,
        max_length=64,
        pattern=r"^[0-9a-f]{64}$",
    ),
]


def check_password_strength(password: str) -> str:
    """Enforces the apps' password rule: at least 8 characters, counted as the web app counts them
    (in UTF-16 code units), a capital letter, and a symbol (anything but an ASCII letter or digit)."""
    if (
        len(password.encode("utf-16-le")) // 2 < 8
        or not re.search(r"[A-Z]", password)
        or not re.search(r"[^a-zA-Z0-9]", password)
    ):
        raise ValueError("password must be at least 8 characters, with a capital letter and a symbol")
    return password


Password = Annotated[str, AfterValidator(check_password_strength)]


class User(BaseModel):
    email: str
    name: str


class UserCreate(User):
    password: Password


class UserUpgrade(BaseModel):
    old_email: str
    email: str
    password: str
    name: str | None = None


class UserVerify(BaseModel):
    email: str
    code: str
    public_key: PublicKeyHex


class UserGet(User):
    model_config = ConfigDict(from_attributes=True)

    id: UUIDStr


class UserUpdate(BaseModel):
    name: str | None = None
    password: Password | None = None


class PasswordReset(BaseModel):
    email: str
    password: Password
    code: str


class CRAUser(UserGet):
    model_config = ConfigDict(from_attributes=True)

    salt: str
    password: str
    authrole: str = helpers.ROLE_CRA_USER
    iterations: int = Field(validation_alias="password_iterations")
    key_length: int = helpers.KEY_LENGTH


class DeviceCreate(BaseModel):
    device_id: str
    public_key: PublicKeyHex
    name: str | None = None


class DeviceGet(DeviceCreate):
    model_config = ConfigDict(from_attributes=True)

    id: UUIDStr


class DesktopNotify(BaseModel):
    target: str
    title: str = Field(default="Deskconn", max_length=200)
    body: str = Field(default="", max_length=2000)


class DesktopCreate(BaseModel):
    authid: str
    public_key: PublicKeyHex
    name: str


class DesktopList(BaseModel):
    name: str | None = None


class DesktopGet(DesktopCreate):
    model_config = ConfigDict(from_attributes=True)

    id: UUIDStr
    realm: str
    user_id: UUIDStr


class DesktopDetach(BaseModel):
    authid: str


class DesktopUpdate(BaseModel):
    id: UUID4
    public_key: PublicKeyHex | None = None
    name: str | None = None


class DesktopUserInviteCreate(BaseModel):
    desktop_id: UUID4
    email: EmailStr
    role: Literal[models.DesktopAccessRole.admin, models.DesktopAccessRole.member]
    expires_in_hours: int = Field(default=72, ge=1, le=168)


class DesktopInviteGet(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUIDStr
    desktop_id: UUIDStr
    role: models.DesktopAccessRole
    status: models.InvitationStatus
    expires_at: DateTimeStr
    created_at: DateTimeStr
    invitee_user_id: UUIDStr


DesktopInviteRespondStatus = Literal[
    models.InvitationStatus.accepted,
    models.InvitationStatus.rejected,
]


class DesktopInviteRespond(BaseModel):
    invitation_id: UUID4
    status: DesktopInviteRespondStatus


class DesktopUserAccessGet(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUIDStr
    desktop_id: UUIDStr
    user_id: UUIDStr
    role: models.DesktopAccessRole
    created_at: DateTimeStr


class DesktopAccessRoleUpdate(BaseModel):
    access_id: UUID4
    role: Literal[models.DesktopAccessRole.admin, models.DesktopAccessRole.member]


class DesktopAccessRevoke(BaseModel):
    access_id: UUID4


class DesktopUserAccessSet(BaseModel):
    desktop_id: UUID4
    user_id: UUID4
    role: Literal[models.DesktopAccessRole.admin, models.DesktopAccessRole.member]


class PrincipalCreate(BaseModel):
    public_key: PublicKeyHex
    expires_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc) + relativedelta(months=1))


class PrincipalRotate(BaseModel):
    old_public_key: PublicKeyHex
    new_public_key: PublicKeyHex


class PrincipalGet(PrincipalCreate):
    model_config = ConfigDict(from_attributes=True)

    id: UUIDStr
    created_at: DateTimeStr
    expires_at: DateTimeStr
    share: bool = False


class DesktopBasicGet(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUIDStr
    name: str


class DesktopInviteInboxGet(DesktopInviteGet):
    desktop: DesktopBasicGet
    inviter: UserGet


class DesktopAccessListRequest(BaseModel):
    desktop_id: UUID4


class DesktopUserAccessDetailGet(DesktopUserAccessGet):
    user: UserGet


class DesktopWithRoleGet(DesktopGet):
    role: models.DesktopAccessRole


class DesktopInviteOutboxGet(DesktopInviteGet):
    invitee_user: UserGet


class InviteCancel(BaseModel):
    invitation_id: UUID4


CLILoginPurpose = Literal["login", "attach"]


class CLILoginStart(BaseModel):
    public_key: PublicKeyHex
    # The name its key gets: at most what the router's account service allows.
    hostname: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
    # What the key is for, so the approval page can say: the CLI's login, or attaching a machine.
    purpose: CLILoginPurpose = "login"


class CLILoginCreate(CLILoginStart):
    device_code_hash: str
    user_code: str
    session_id: int
    expires_at: datetime


class CLILoginStartGet(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    device_code: str
    user_code: str
    verification_uri: str
    expires_in: int
    interval: int


class CLILoginGet(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    user_code: str
    hostname: str
    purpose: CLILoginPurpose


CLILoginPollStatus = Literal["pending", "approved", "denied", "expired"]


class CLILoginPoll(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    status: CLILoginPollStatus
    authid: str | None = None
    expires_at: DateTimeStr | None = None
