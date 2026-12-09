# DeskConn Management

DeskConn's cloud service. Accounts, keys, machines, access and invitations are
the router's (XConn's `xconn-iam`); this service adds what is DeskConn's own.
Built with Python and [XConn](https://github.com/xconnio/xconn), it exposes RPCs
through the DeskConn Hub and stores its data next to the router's, in SQLite or
PostgreSQL.

## Responsibilities

- **Email:** delivers the router's codes and invitations (`com.deskconn.email.send`).
- **CLI login:** the CLI's browser login, which approves a key with `principal.grant`.
- **Shares:** files shared from a machine by link or to named accounts. Machines
  call in through their own realm, and recipients join it with a ticket.

## How it fits

```mermaid
flowchart LR
    C["CLI / Web / Mobile"]
    H["DeskConn Hub<br/>Relay router"]
    M["Management service"]
    DB[("SQLite or PostgreSQL")]

    C <--> H
    H <-->|"RPCs and events"| M
    H <--> DB
    M <--> DB
```

Management connects to the Hub's shared `com.deskconn` realm using
CryptoSign. It reads the router's account tables, never writes them, and its
shares refer to them, so both use one database: a SQLite file, or Postgres.

## Local development

Use Python 3.12 or newer, uv and Make; Docker Compose only for Postgres.
Start with a working [DeskConn Hub](https://github.com/xconnio/deskconn-hub)
deployment and matching service credentials.

```sh
make setup
```

This creates `.venv`, installs the service and test dependencies, and copies
`example.env` to `.env`. Edit `.env` for the database, Hub connection, and email
settings before continuing:

```sh
# start the Hub once with iam.store set to the same database: it creates its tables
make migrate
make run
```

`example.env` uses SQLite at `/var/lib/deskconn/deskconn.db`. For Postgres, run
`make db` first and set `DESKCONN_DATABASE_URL` as `example.env` shows.
Migrations need the Hub's tables, which it creates when it first starts. The service uses the
published XConn Python package; supported wheels include the native runtime, so
normal installation needs neither Rust nor a sibling XConn checkout.

See [configuration and deployment](docs/deployment.md) for connection URLs,
CryptoSign credentials, email settings, Docker, and migrations.

## Checks

```sh
make lint
make test
```

`make format` applies formatting. See [testing](docs/testing.md) for test scope
and the optional real-router integration test.
