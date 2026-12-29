# Connector: `ssh_auth`

Normalizes SSH authentication records (`failed_password`, `invalid_user`, `accepted_password`, `accepted_publickey`) into `NormalizedEvent` objects with `event_category: authentication`.

- Drops benign `keepalive` and `healthcheck_ok` records at ingestion.
- Redacts inline passwords, tokens, and secrets before persistence.
