"""A real database for tests, migrated, on SQLite and, when TEST_POSTGRES_URL is set, on Postgres."""

import os
import subprocess
import sys
from pathlib import Path

import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker

from deskconn.database.database import make_engine

ROOT = Path(__file__).resolve().parent.parent

URLS = ["sqlite"] + (["postgresql"] if os.getenv("TEST_POSTGRES_URL") else [])


def migrate(url: str) -> None:
    env = {**os.environ, "DESKCONN_DATABASE_URL": url}
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=ROOT, env=env, check=True)


@pytest_asyncio.fixture(params=URLS)
async def database(request, tmp_path):
    """A migrated database, with a session maker, for each backend under test."""
    if request.param == "sqlite":
        url = f"sqlite+aiosqlite:///{tmp_path / 'deskconn.db'}"
    else:
        url = os.environ["TEST_POSTGRES_URL"]

        engine = make_engine(url)
        async with engine.begin() as connection:
            await connection.execute(text("DROP SCHEMA IF EXISTS share, deskconn CASCADE"))
        await engine.dispose()

    migrate(url)
    engine = make_engine(url)
    yield async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
    await engine.dispose()
