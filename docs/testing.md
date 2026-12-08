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
mode. The tests check procedure registration, callers' roles and identities, the
CLI login, shares and the service launcher, with the database mocked. They do
not replace a run against PostgreSQL and the Hub.
