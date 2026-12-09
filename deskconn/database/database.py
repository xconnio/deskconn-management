import os

from dotenv import load_dotenv
from sqlalchemy import event
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

load_dotenv()

DATABASE_URL = os.getenv("DESKCONN_DATABASE_URL", None)

if DATABASE_URL is None or DATABASE_URL == "":
    raise ValueError("'DESKCONN_DATABASE_URL' missing in environment variables.")

# The tables' schemas on Postgres. SQLite has none: the router's tables and these share one file.
SCHEMAS = ("deskconn", "share", "iam")


def is_sqlite(url: str) -> bool:
    return make_url(url).get_backend_name() == "sqlite"


def schema_map(url: str) -> dict:
    return {schema: None for schema in SCHEMAS} if is_sqlite(url) else {}


def make_engine(url: str, **kwargs) -> AsyncEngine:
    if not is_sqlite(url):
        return create_async_engine(url, **kwargs)

    # The router writes the same file: wait for its writes rather than fail.
    engine = create_async_engine(
        url,
        connect_args={"timeout": 30},
        execution_options={"schema_translate_map": schema_map(url)},
        **kwargs,
    )

    @event.listens_for(engine.sync_engine, "connect")
    def configure(dbapi_connection, _record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys = ON")
        cursor.execute("PRAGMA journal_mode = WAL")
        cursor.close()

    return engine


engine = make_engine(DATABASE_URL, echo=False)

AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False, autoflush=False, autocommit=False)


async def get_database() -> AsyncSession:
    async with AsyncSessionLocal() as session:
        yield session
