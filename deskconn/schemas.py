from __future__ import annotations

from typing import Annotated, Literal
from datetime import datetime

from pydantic import BaseModel, ConfigDict, PlainSerializer, StringConstraints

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
