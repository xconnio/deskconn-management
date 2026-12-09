import asyncio
from logging.config import fileConfig

from alembic import context
from sqlalchemy import pool, text
from sqlalchemy.engine import Connection

from deskconn import iam, models
from deskconn.share import models as share_models  # noqa: F401 (its tables)
from deskconn.models import DESKCONN_SCHEMA
from deskconn.database.database import DATABASE_URL, is_sqlite, make_engine, schema_map

config = context.config

config.set_main_option("sqlalchemy.url", DATABASE_URL)
SQLITE = is_sqlite(DATABASE_URL)
# On SQLite, autogenerate can't match the models' schemas: it would drop the router's tables and
# add these again.
if SQLITE and getattr(config.cmd_opts, "autogenerate", False):
    raise SystemExit("Generate migrations against Postgres: set DESKCONN_DATABASE_URL to one.")
# SQLite has no schemas: the version table and the rest go in the file's one namespace.
VERSION_SCHEMA = None if SQLITE else DESKCONN_SCHEMA


if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = models.Base.metadata


def include_object(object, name, type_, reflected, compare_to) -> bool:
    # The router migrates its own tables.
    return not (type_ == "table" and (object.schema == iam.SCHEMA or (reflected and compare_to is None)))


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode.

    This configures the context with just a URL
    and not an Engine, though an Engine is acceptable
    here as well.  By skipping the Engine creation
    we don't even need a DBAPI to be available.

    Calls to context.execute() here emit the given string to the
    script output.

    """
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        include_schemas=not SQLITE,
        include_object=include_object,
        version_table_schema=VERSION_SCHEMA,
        render_as_batch=SQLITE,
    )

    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    connection = connection.execution_options(schema_translate_map=schema_map(DATABASE_URL))
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
        include_schemas=not SQLITE,
        include_object=include_object,
        version_table_schema=VERSION_SCHEMA,
        render_as_batch=SQLITE,
    )

    with context.begin_transaction():
        if not SQLITE:
            connection.execute(text(f"CREATE SCHEMA IF NOT EXISTS {DESKCONN_SCHEMA}"))
        context.run_migrations()


async def run_async_migrations() -> None:
    """In this scenario we need to create an Engine
    and associate a connection with the context.

    """

    connectable = make_engine(DATABASE_URL, poolclass=pool.NullPool)

    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)

    await connectable.dispose()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode."""

    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
