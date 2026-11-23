# Authenticated PostgreSQL logical backups

NAS-0008 and NAS-0116 remain **Partial**. The CLI creates an encrypted PostgreSQL
logical backup and authenticates it into a new staging directory. It does not
restore a database, change services, activate a release or approve production
recovery. Existing SQLite backup/API entry points still reject PostgreSQL.
The [execution report](reports/2026-11-23-postgres-backup-readiness.md) separates
actual Windows, Ubuntu, systemd and hosted results from configuration and plans.
The application schema remains 103; this feature adds no migration.

## Prerequisites

Use the normal database configuration and `database.dsn_ref`. Environment and
file references use the existing secret resolver. Keep the URI in that provider,
not in command arguments or source control. Example configuration fragment:

```yaml
database:
  backend: postgres
  dsn_ref: "file:postgres.dsn"
  sslmode: verify-full
  production_require_tls: true
security:
  secrets:
    enabled: true
    providers: ["env", "file"]
    file_base_dir: /etc/aegisnas/secrets
    max_secret_bytes: 8192
    production_require_references: true
```

The secret must be a complete `postgres://` or `postgresql://` URI with one TCP
host, user and database. User/database names begin with an ASCII letter or
underscore and contain only letters, digits, periods, underscores or hyphens.
Quoted roles, keyword DSNs, socket paths, multi-host URIs and arbitrary options
need separate support. URI-encode password characters; escaped spaces, colons,
backslashes and punctuation have real fixture coverage.

Configured TLS policy overrides a conflicting URI `sslmode`. Verification modes
require an explicit absolute `sslrootcert` path; `sslcert` and `sslkey` must appear
together. Referenced files need protected ancestry and Linux private keys must
be private to their owner. There is no downgrade fallback. `disable` is accepted
only under the existing explicit lab policy.

Start without ambient `PG*` variables. The command refuses ambiguity without
mutating process-wide settings. The child receives an explicit environment, a
private password file and an empty private home. No DSN or password appears in
the child's argument list or environment. Tool diagnostics are bounded and
suppressed because libpq errors may contain sensitive connection information.

Supply an absolute protected path to the real `pg_dump`, normally
`/usr/lib/postgresql/18/bin/pg_dump`, rather than a wrapper or symbolic link.
Its major must match the server, and its digest is checked before and after the
export. Protect shared libraries and the execution environment too; an executable
hash is not builder/full-image attestation. The parser admits majors 14–19;
actual tested versions/platforms are in the report, not inferred from that range.
PostgreSQL 14 reached end-of-life on November 12, 2026. Its tests are legacy
recovery/migration compatibility evidence. Use a supported, patched server/client
for deployment. See [upstream version policy](https://www.postgresql.org/support/versioning/).

Provision a separate 32-byte random recovery key in an owner-only regular file.
The [existing key instructions](authenticated-recovery-staging.md#key-and-recovery-record)
apply. Linux rejects unsafe ownership, links and writable ancestry. Windows tests
exercise functionality, not Windows ACL certification.

## Create and record

Create a protected destination directory first. The output file must not exist:

```sh
sudo aegis-admin create-sealed-postgres-backup \
  --config /etc/aegisnas/config.yaml \
  --pg-dump /usr/lib/postgresql/18/bin/pg_dump \
  --key-file /etc/aegisnas/recovery-keys/postgres-1 \
  --recovery-context appliance-42/postgres/recovery-1 \
  --output /protected/backups/postgres-1.aegis-pg
```

Record the sealed SHA-256, context, key reference/version, schema and intended
compatible release independently. An untrusted accompanying checksum is not that
record. The receipt includes metadata/counts, not credentials or row values.
`production_activation_authorized` remains false.

The exporter requires a primary and the current AegisNAS schema in
`public.schema_version`. It never migrates or seeds the source. A read-only,
repeatable-read transaction exports a snapshot shared by table counts and
`pg_dump`. Row-security filtering is disabled; incomplete visibility fails.
The export role needs access to all included data, sequences and large objects.
Successful fixtures use a non-superuser database owner.

There are no table/schema exclusions. Ordinary tables in non-system schemas,
sequences and large objects are included. Foreign, materialized, partitioned and
unlogged tables, and extensions other than `plpgsql`, are rejected for separate
coverage. Inventory is bounded to 4,096 tables. Native sequence allocation is
not MVCC state and can advance while the row snapshot is held; coordinated
recovery remains separate. See [pg_dump snapshots](https://www.postgresql.org/docs/18/app-pgdump.html).

The operation needs two connections. Normal read locks may delay DDL. The
snapshot holder uses the configured connection/statement timeouts and a ten-second
lock timeout. Native pg_dump resets its session's statement timeout; its table-lock
phase instead uses `--lock-wait-timeout=10000`. The complete child process remains
bounded by the 30-minute context deadline, output limits and cleanup waits. Do not
interpret the configured application statement timeout as a per-statement limit
inside pg_dump. See [the upstream implementation](https://github.com/postgres/postgres/blob/REL_18_7/src/bin/pg_dump/pg_dump.c).
These are not kernel deadlines for stalled filesystem I/O.

## Authenticate and stage

Supply the approved digest and context from the independent record:

```sh
sudo aegis-admin stage-sealed-postgres-backup \
  --input /protected/backups/postgres-1.aegis-pg \
  --key-file /etc/aegisnas/recovery-keys/postgres-1 \
  --recovery-context appliance-42/postgres/recovery-1 \
  --expected-sha256 FULL_DIGEST_FROM_TRUSTED_RECOVERY_RECORD \
  --output-dir /protected/recovery/postgres-review-1
```

The parent must be protected; the staging directory must not exist. Digest and
AEAD authentication precede metadata parsing/file creation. Wrong keys, contexts,
authentic-but-unapproved snapshots and tampering fail closed. SQLite and
PostgreSQL envelopes cannot be substituted for each other.

Staging writes only `manifest.json` and `database.dump`: mode-0600 files in a
mode-0700 Linux directory. The dump is plaintext sensitive data. Interrupted
staging may leave an incomplete private directory, not a successful recovery.
The exporter removes only its own transient workspace; cleanup failure prevents
a successful return. Abrupt termination, storage remanence and power-loss
durability are not certified.

Authentication does not sanitize SQL. Review the source and rehearse restoration
into a new disposable database under a restricted role. PostgreSQL explains
source-controlled code execution in [pg_restore](https://www.postgresql.org/docs/18/app-pgrestore.html).
The fixture uses `--exit-on-error --single-transaction`, checks every table's
count/content, large-object bytes and sequence high-water behavior, and confirms
that a post-snapshot write is excluded. It omits owner, ACL and comment application
in this restricted-role rehearsal; production privilege restoration is not certified.

## Format, bounds and remaining work

The prefix is `AEGISNAS-PG-RECOVERY` followed by bytes `00 01`. Standard AES-256-GCM
with Go's random-nonce API authenticates that format and the external context.
The encrypted payload contains a four-byte big-endian manifest length, canonical
JSON and an uncompressed custom-format PostgreSQL dump. Unknown/duplicate fields,
wrong versions, excessive sizes, duplicate tables and dump-hash mismatches fail.

The dump ceiling is 512 MiB; metadata is limited to 1 MiB. Memory use may be
multiple times archive size. These are defensive bounds, not Raspberry Pi
capacity evidence. This is not streaming enterprise backup, PITR/WAL archival,
managed snapshots, FIPS certification or offsite retention. Key-use limits and
rotation require governance. No cryptographic dependency or unsigned fallback
is added.

Global roles/tablespaces, appliance configuration, external services/key state,
scheduling/retention, final synchronization, activation, rollback and HA/soak
acceptance remain open. NAS-0008 and NAS-0116 remain Partial.

## Repeatable fixture

Use only a disposable cluster with CREATE DATABASE/ROLE privileges supplied
through `AEGIS_TEST_POSTGRES_DSN`. The script creates unique source/target
databases and a restricted role and preserves its private state:

```sh
go build -o build/recovery-bin/aegis-admin ./cmd/aegis-admin
python3 scripts/test_postgres_backup_cli.py \
  --admin-bin build/recovery-bin/aegis-admin \
  --pg-bin /usr/lib/postgresql/18/bin \
  --output /private/new-postgres-backup-fixture
```

Optional `--tls-ca` and `--tls-wrong-ca` add verify-full and rejection checks
against a fixture certificate identifying `localhost`. Publish only top-level
logs and `result.json`, never `state/`, keys, connection files, dumps, encrypted
fixture archives or database directories.
