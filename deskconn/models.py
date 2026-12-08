import enum
import uuid

from sqlalchemy import BigInteger, DateTime, Enum, MetaData, Text, UUID
from sqlalchemy.orm import declarative_base, mapped_column

from deskconn import helpers


DESKCONN_SCHEMA = "deskconn"

metadata = MetaData(schema=DESKCONN_SCHEMA)
Base = declarative_base(metadata=metadata)


class CLILoginStatus(str, enum.Enum):
    pending = "pending"
    approved = "approved"
    denied = "denied"


class CLILogin(Base):
    """A browser login started by the CLI, until the CLI polls for its answer or it expires."""

    __tablename__ = "cli_logins"

    id = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    # sha256 of the code only the CLI holds, so the table can't be used to poll.
    device_code_hash = mapped_column(Text, unique=True, nullable=False)
    user_code = mapped_column(Text, unique=True, nullable=False)
    public_key = mapped_column(Text, nullable=False)
    hostname = mapped_column(Text, nullable=False)
    purpose = mapped_column(Text, nullable=False, default="login", server_default="login")
    status = mapped_column(
        Enum(CLILoginStatus, name="cli_login_status", schema=DESKCONN_SCHEMA),
        nullable=False,
        default=CLILoginStatus.pending.value,
    )
    expires_at = mapped_column(DateTime(timezone=True), nullable=False)
    created_at = mapped_column(DateTime(timezone=True), default=helpers.utcnow)

    # The WAMP session that started it: one pending login per session.
    session_id = mapped_column(BigInteger, nullable=False)

    # The account that approved it.
    email = mapped_column(Text)
