# DeskConn Management

DeskConn's cloud service. Accounts, keys, machines, access and invitations are
the router's (XConn's `xconn-iam`); this service adds what is DeskConn's own.
Built with Python and [XConn](https://github.com/xconnio/xconn), it exposes RPCs
through the DeskConn Hub and stores its data in PostgreSQL.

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
    DB[("PostgreSQL")]

    C <--> H
    H <-->|"RPCs and events"| M
    M <--> DB
```

Management connects to the Hub's shared `com.deskconn` realm using
CryptoSign. It reads the router's `iam` schema, never writes it.

## Local development

Use Python 3.12 or newer, uv, Make, and Docker Compose for the local database.
Start with a working [DeskConn Hub](https://github.com/xconnio/deskconn-hub)
deployment and matching service credentials.

```sh
make setup
```

This creates `.venv`, installs the service and test dependencies, and copies
`example.env` to `.env`. Edit `.env` for the database, Hub connection, and email
settings before continuing:

```sh
make db       # PostgreSQL and its roles
# start the Hub once: it creates the iam schema's tables
make migrate
make run
```

`make db` starts PostgreSQL and initializes the database roles; migrations need
the Hub's tables, which it creates when it first starts. The service uses the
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
