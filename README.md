# DeskConn Management

DeskConn's cloud service. Accounts, keys, machines, access and invitations are
the router's (XConn's `xconn-iam`); this service adds what is DeskConn's own.
Built with Python and [XConn](https://github.com/xconnio/xconn), it exposes RPCs
through the DeskConn router and keeps its data in its own database, SQLite or
PostgreSQL.

## Responsibilities

- **Email:** delivers the router's codes and invitations (`com.deskconn.email.send`).
- **CLI login:** the CLI's browser login, which approves a key with `principal.grant`.
- **Shares:** files shared from a machine by link or to named accounts. Machines
  call in through their own realm, and recipients join it with a ticket
  ([protocol](docs/shares.md)).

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

Management connects to the router's shared `com.deskconn` realm using
CryptoSign. It keeps its own database, a SQLite file or Postgres, and learns
about accounts, keys and machines only through the router's `io.xconn.iam.*`
procedures and events.

## Local development

Use Python 3.12 or newer, uv and Make; Docker Compose only for Postgres.
Start with a working [DeskConn cloud router](https://github.com/xconnio/deskconn/tree/main/deploy/cloud-router)
deployment and matching service credentials.

```sh
make setup
```

This creates `.venv`, installs the service and test dependencies, and copies
`example.env` to `.env`. Edit `.env` for the database, router connection, and email
settings before continuing:

```sh
make migrate
make run
```

`example.env` uses SQLite at `/var/lib/deskconn-services/deskconn.db`. For Postgres,
run `make db` first and set `DESKCONN_DATABASE_URL` as `example.env` shows. The service uses the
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
