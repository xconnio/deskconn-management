# Configuration and deployment

DeskConn Management needs the router's database, SQLite or PostgreSQL, and a running
[DeskConn Hub](https://github.com/xconnio/deskconn-hub). It joins the shared
`com.deskconn` realm as a service using CryptoSign.

The Docker image, Compose service, database, and several environment variables
retain the historical `deskconn-account-service` name. These identifiers have
not been renamed with the repository.

## Environment

Run `make setup` once, then edit its generated `.env`. Re-running `make setup`
overwrites `.env` with `example.env`; to refresh dependencies without replacing
configuration, use:

```sh
uv pip install -e '.[test]'
```

| Variable | Purpose |
| --- | --- |
| `DESKCONN_DATABASE_URL` | `sqlite+aiosqlite:///<file>` or `postgresql+asyncpg://…`: the router's `iam.store` |
| `ACCOUNT_SERVICE_DB_USER`, `ACCOUNT_SERVICE_DB_PASSWORD` | Postgres only: Management's role; also used by `make db` |
| `ROUTER_DB_USER`, `ROUTER_DB_PASSWORD` | Postgres only: the Hub's role, which owns the `iam` schema |
| `ROUTER_URL` | Hub WAMP endpoint; for local RawSocket, use `rs://127.0.0.1:8084/rs` |
| `DESKCONN_ACCOUNT_AUTHID` | Service identity; the supplied deployment uses `deskconn-account-service` |
| `DESKCONN_ACCOUNT_PRIVATE_KEY` | Service CryptoSign private key; its public key must match the Hub configuration |
| `X_DEBUG` | When true, prints email contents including verification codes instead of sending them |
| `RESEND_API_KEY` | Required for email delivery when debug mode is disabled |
| `DESKCONN_CLI_LOGIN_URL` | Where the CLI's browser login is approved |
| `DESKCONN_SHARE_URL` | The share site, for named shares' links |

Use deployment-specific credentials outside local development. Configure the
Hub's `DESKCONN_ACCOUNT_SERVICE_PUBLIC_KEY` to match the service key. The service
identity must have permission to register its RPCs and perform its Hub operations.

The host example defaults to a WebSocket URL; set `ROUTER_URL` explicitly to an
endpoint enabled by your Hub. The Python client also supports RawSocket with
`rs://`; `rss://` is not the spelling used by this transport.

## Database and migrations

Management and the Hub share one database: the Hub's `iam.store` and
`DESKCONN_DATABASE_URL` name the same one.

- **SQLite:** one file, such as `/var/lib/deskconn/deskconn.db`, on a local disk
  both processes can open. Back it up with `sqlite3 deskconn.db ".backup <file>"`.
- **Postgres:** `make db` starts it and creates both roles. The Hub owns the
  `iam` schema; Management may only read it and refer to it.

Start the Hub once, so it creates its tables, which the shares refer to; the
migration stops if they aren't there. Then, on the host:

```sh
make migrate
```

With SQLite in production, migrate in the service's container instead, as root,
like the Hub, so the database's files keep one owner:

```sh
docker compose run --rm deskconn-account-service alembic upgrade head
```

To create a migration after a model change, against Postgres (it refuses
SQLite, where autogenerate can't match the models' schemas):

```sh
make migration name=describe_the_change
```

Review generated migrations, and check they run on both databases.

## Email

`example.env` enables `X_DEBUG=true` for local development. Verification codes
appear in service logs; no Resend API key is needed in that mode.

For actual delivery, disable debug mode and configure Resend. Email template
aliases and the sender are defined in `deskconn/helpers.py`; templates are in
`deskconn/email_templates.py`. After configuring the deployment's Resend account,
sync its templates with:

```sh
.venv/bin/python -m deskconn.email_templates
```

## Docker

The included Compose setup shares the `deskconn` Docker network with the Hub.
Migrate the database first (above), then configure `.env` for service-to-service
addresses:

```dotenv
ROUTER_URL=rs://deskconn-hub:8084/rs
```

With SQLite, the service mounts `/var/lib/deskconn`, as the Hub does. With
Postgres, use the `deskconn-account-service-postgres` host in
`DESKCONN_DATABASE_URL`.

Start the service:

```sh
make run-docker
```

The Compose service runs `xconnio/deskconn-account-service:latest`; it does not
build the local checkout automatically. Override the image to test your own
build. When running migrations from the host again, use a host-reachable
`DESKCONN_DATABASE_URL`.

For the complete local DeskConn stack, see the
[DeskConn self-hosting guide](https://github.com/xconnio/deskconn/blob/main/docs/self-hosting.md).
