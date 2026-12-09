# Testing

Install test dependencies with `make setup` for a new checkout. For an existing
virtual environment, preserve your `.env` and run:

```sh
uv pip install -e '.[test]'
```

Then run:

```sh
make lint
make test
```

`make format` applies formatting. For a read-only format check:

```sh
.venv/bin/ruff format --check .
```

The test configuration supplies an isolated database URL and enables debug email
mode. Most tests check procedure registration, callers' roles and identities, the
CLI login, shares and the service launcher, with the database mocked.

`tests/test_database.py` runs the queries on a real database, with the router's
tables as xconn-iam creates them: on SQLite always, and on Postgres too when
`TEST_POSTGRES_URL` is set, as CI does:

```sh
TEST_POSTGRES_URL=postgresql+asyncpg://<user>:<password>@localhost/<empty database> make test
```

It drops and recreates the `iam`, `share` and `deskconn` schemas there.
