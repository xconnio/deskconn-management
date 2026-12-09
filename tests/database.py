"""A real database for tests: the router's tables (as xconn-iam creates them) plus this service's
migrations, on SQLite and, when TEST_POSTGRES_URL is set, on Postgres."""

import os
import subprocess
import sys
from pathlib import Path

import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker

from deskconn.database.database import make_engine

ROOT = Path(__file__).resolve().parent.parent

# The parts of xconn-iam's migrations this service reads.
ROUTER_TABLES = {
    "sqlite": """
CREATE TABLE accounts (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
    verified_at INTEGER, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, version INTEGER NOT NULL);
CREATE TABLE principals (id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE, public_key TEXT NOT NULL UNIQUE,
    device_id TEXT, name TEXT, created_at INTEGER NOT NULL, issued_at INTEGER NOT NULL, expires_at INTEGER);
CREATE TABLE resources (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    name TEXT NOT NULL, authid TEXT NOT NULL UNIQUE, public_key TEXT NOT NULL UNIQUE, realm TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, version INTEGER NOT NULL);
CREATE TABLE access (resource_id TEXT NOT NULL REFERENCES resources (id) ON DELETE CASCADE,
    account_id TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE, role TEXT NOT NULL,
    created_at INTEGER NOT NULL, PRIMARY KEY (resource_id, account_id));
""",
    "postgresql": """
DROP SCHEMA IF EXISTS iam, share, deskconn CASCADE;
CREATE SCHEMA iam;
CREATE TABLE iam.accounts (id uuid PRIMARY KEY, email text NOT NULL UNIQUE, name text NOT NULL,
    verified_at timestamptz, created_at timestamptz NOT NULL, updated_at timestamptz NOT NULL,
    version bigint NOT NULL);
CREATE TABLE iam.principals (id uuid PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES iam.accounts (id) ON DELETE CASCADE, public_key text NOT NULL UNIQUE,
    device_id text, name text, created_at timestamptz NOT NULL, issued_at timestamptz NOT NULL,
    expires_at timestamptz);
CREATE TABLE iam.resources (id uuid PRIMARY KEY,
    owner_id uuid NOT NULL REFERENCES iam.accounts (id) ON DELETE CASCADE, name text NOT NULL,
    authid text NOT NULL UNIQUE, public_key text NOT NULL UNIQUE, realm text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL, updated_at timestamptz NOT NULL, version bigint NOT NULL);
CREATE TABLE iam.access (resource_id uuid NOT NULL REFERENCES iam.resources (id) ON DELETE CASCADE,
    account_id uuid NOT NULL REFERENCES iam.accounts (id) ON DELETE CASCADE, role text NOT NULL,
    created_at timestamptz NOT NULL, PRIMARY KEY (resource_id, account_id));
""",
}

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
        for statement in ROUTER_TABLES[engine.dialect.name].split(";"):
            if statement.strip():
                await connection.execute(text(statement))
    await engine.dispose()

    migrate(url)
    engine = make_engine(url)
    yield async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
    await engine.dispose()
