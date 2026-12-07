# Authenticated offline SQLite restore

`aegis-admin restore-sealed-upgrade-rollback-package` authenticates an independently
approved encrypted SQLite recovery package before replacing the existing database
and configuration. It requires the current schema and the original destination
paths. This is an administrative offline operation; it does not stop services,
activate a release, authorize a downgrade or reset release admission state.

The former live rollback API/CLI is disabled. Schema equality cannot make it safe
to overwrite a database that other services still hold open. SQLite documents the
[corruption risk of replacing an open database](https://www.sqlite.org/howtocorrupt.html#_unlinking_or_renaming_a_database_file_while_in_use).
The UI provides inspection only, the old restore API returns HTTP 409 without
reading its upload, and the raw ZIP helper rejects `--apply` and `--force-offline`.

## Required recovery record and maintenance

Create the encrypted package using the [sealed snapshot procedure](authenticated-recovery-staging.md).
Keep its SHA-256, recovery context, key reference/version and intended compatible
release in a separately protected recovery record. The backup itself cannot select
its approved digest or key. File and environment secrets, certificates and other
external dependencies are not included in this SQLite package: provision the
approved versions before restoration. The reference check proves availability,
not that an external secret still has its historical value.

Use the admitted, compatible administrative CLI. Stop **every** SQLite client,
including all AegisNAS writers, FreeRADIUS SQL users, background jobs and external
readers. Complete SQLite checkpoint/recovery while the original state is intact.
Do not delete WAL, SHM or journal files manually. The command rejects those sidecars;
their absence does not prove that clients have stopped. Keep services stopped until
configuration, data and reference checks have been reviewed.

```sh
sudo /opt/aegisnas/bin/aegis-admin restore-sealed-upgrade-rollback-package \
  --config /etc/aegisnas/config.yaml \
  --input /protected/backups/approved.aegis-recovery \
  --key-file /protected/recovery-keys/key-1 \
  --recovery-context appliance-42/recovery-1 \
  --expected-sha256 DIGEST_FROM_INDEPENDENT_RECOVERY_RECORD \
  --confirm 'RESTORE AUTHENTICATED SQLITE OFFLINE'
```

The existing configuration and database must be regular files at protected paths.
Links and unsafe Linux ownership/write permissions are rejected. PostgreSQL, a
missing live database, different paths or schema versions require a separate
recovery procedure. There is no automatic migration or unsigned fallback.

## Validation and replacement

The command checks the exact ciphertext digest and AES-GCM authentication before
archive parsing. It validates a bounded private extraction, the actual recovered
YAML, database path, SQLite integrity, manifest schema and actual schema in both
databases. Preflight uses SQLite's [read-only immutable mode](https://www.sqlite.org/uri.html)
after the offline/no-sidecar checks, so inspecting the live schema cannot create a
new WAL or SHM file. Immutable mode is suitable only while the file cannot change.

Configured references reported by the secret-provider inventory and stored enabled
UDP RADIUS-client references must resolve. Missing/unsupported providers and inline
values forbidden by the recovered policy block before replacement. This check is
not certification of every credential consumer or external integration.

Both replacements and private safety copies are prepared beside their destinations
before either destination changes. The paths and sidecars are checked again before
publication. An ordinary in-process replacement failure restores files already
replaced; compensation failures identify the retained safety file. A successful
result reports `restored_offline` and `production_activation_authorized: false`.
The original authentication receipt remains `authenticated_for_staging`; it is not
a portable release signature or a production activation approval.

Safety copies remain as `.aegis-restore-before-*` files beside their destinations.
Keep them protected under the recovery retention policy. Replacements and safety
files use mode 0600 on Linux, owned by the invoking administrator; review daemon
access before starting services. The transient plaintext extraction is removed
after the command returns. Windows tests exercise logic, not Linux permissions or
Windows ACL certification.

This is not a durable transaction across files, services, firewall and external
side effects. Process termination or power loss between file replacements can
require manual recovery from the retained safety copies. Coordinated production
activation, authenticated whole-appliance recovery, PostgreSQL/PITR, secret/key
recovery, HA and physical power-loss acceptance remain open in NAS-0116/0134.

## Isolated executable fixture

```sh
go build -o build/recovery-bin/aegis-admin ./cmd/aegis-admin
python3 scripts/test_authenticated_restore_cli.py \
  --admin-bin build/recovery-bin/aegis-admin \
  --output build/authenticated-restore-cli
```

The fixture creates a fresh populated database and synthetic secrets. It checks
wrong keys/contexts/digests, authenticated tampering, sidecars, missing references,
the disabled legacy command, successful restore, integrity and private safety
copies. Go tests additionally inject failure during configuration replacement and
assert that the previous database/configuration are preserved. Neither fixture
restores the deployed VM database.
