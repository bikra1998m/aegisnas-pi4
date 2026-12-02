# Ubuntu lab release deployment

`scripts/deploy_lab_release.py` upgrades an existing standard Ubuntu VM installation
under `/opt/aegisnas`, using `/etc/aegisnas/config.yaml` and the SQLite database at
`/var/lib/aegisnas/data.db`. It is a **lab maintenance tool**, not production
admission, a fresh installer, a PostgreSQL cutover tool or a rolling HA upgrade.
NAS-0116, NAS-0133 and NAS-0134 remain Partial.

The command uses a specific development archive approved by its independent
SHA-256 and source commit. Obtain the GitHub Actions artifact digest through the
trusted repository connection, verify the entire downloaded ZIP against that
digest, and verify the selected archive against its manifest inside that verified
ZIP. Do not substitute a checksum supplied alongside an untrusted download.
Use a root-owned, non-writable tool checkout and preserve the passing workflow
and artifact identity with the deployment record.

```sh
sudo python3 scripts/deploy_lab_release.py \
  --artifact /protected/download/aegisnas-linux-amd64.tar.gz \
  --expected-sha256 APPROVED_ARCHIVE_SHA256 \
  --commit APPROVED_SOURCE_COMMIT \
  --repository bikra1998m/aegisnas-pi4 \
  --confirm 'DEPLOY LAB CANDIDATE'
```

Prefer a transient systemd service for remote execution so losing SSH does not
terminate maintenance. Supply the existing `/etc/default/aegisnas` environment
file through systemd; do not copy its secret values into command arguments,
source code or reports. The tool requires root, Linux, the standard six health
ports, nftables and one local filesystem for the selected rollback paths.
The confirmation deliberately identifies lab deployment. There is no option to
manufacture a signed admission receipt or reset the production sequence store.
For signed candidates, provide both `--admission-policy` and `--admission-state`
using the [offline/online signed activation procedure](offline-release-verification.md).
That mode performs real admission and two reverification checks; a verification
failure never falls back to digest-only activation.
Use `systemd-run --no-block` when launching a `Type=oneshot` maintenance unit;
then monitor its systemd result and protected transaction journal separately.
Without `--no-block`, an SSH client can time out while the already-started
maintenance unit continues running. Do not launch a duplicate transaction in
response to that client timeout.

Before stopping services, the tool validates bounded archive extraction, the
exact release identity, all payload checksums, current clean-source dependency
evidence, required ELF binaries and architecture, and the built UI. It rechecks
the prepared payload immediately before maintenance. It requires the existing
core services to be healthy and uses the candidate CLI to rehearse SQLite
migration on a consistent copy. A rehearsal or evidence failure does not stop
the application.

Maintenance is serialized by an OS lock. The command stops AegisNAS writers and
FreeRADIUS, holds a SQLite exclusive transaction while copying recovery state,
and verifies both the source and copy inventories. Protected snapshots include
application data/configuration, the environment file, RADIUS, dnsmasq and netplan
configuration, and the nftables ruleset. It preserves file ownership/modes and
internal configuration links; escaping links, special files and hard links are
rejected. Snapshot limits are 4 GiB and 100,000 entries per selected tree, with
an aggregate byte/space check before maintenance. Use another recovery mechanism
if the installation exceeds these bounds.

Generated FreeRADIUS files use mode 0640 and the group of the packaged RADIUS
configuration directory. This lets the daemon read root-created dictionaries
without exposing configuration secrets to every local account. Packaged relative
module symlinks are retained; the writer rejects paths outside that directory,
hard links and special files. The configuration directory must therefore retain
the daemon-readable group assigned by the Ubuntu package.

After a successful snapshot it switches the binary/UI paths to the versioned
candidate, applies the migration, restarts only previously active managed units,
and checks service state and health endpoints. Previously inactive AI/telemetry
services remain inactive. The tool does not seed accounts, rewrite the main
configuration, install OS packages or reboot the VM. Ordinary application startup
still regenerates managed network/RADIUS configuration from the existing settings.

An ordinary activation or health failure stops writers again and validates the
snapshots before restoring data, configuration, binaries, UI, build identity and
nftables. Failed candidate state is moved into the protected transaction directory
instead of being deleted. The previous services must pass health checks before
the journal can say `rolled_back`. If recovery fails, the journal says
`recovery_required` and service startup remains interlocked.

## Interrupted maintenance

Transactions and logs live under `/opt/aegisnas/.lab-transactions/` with mode 0700.
They contain plaintext secrets and must stay private. Inventory checks are local
integrity checks under root ownership, not encryption or an external signature.
Do not upload these directories or copy their data into support bundles.

Each managed unit receives a deployment drop-in using
[`ConditionPathExists`](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html#ConditionPathExists=).
While `.lab-deployment-incomplete` exists, a new start is blocked. The marker is
removed only after the data/payload transition is complete, immediately before
starting the candidate or restored services. A crash in an earlier phase therefore
requires explicit journal recovery before startup:

```sh
sudo python3 scripts/deploy_lab_release.py \
  --recover /opt/aegisnas/.lab-transactions/TRANSACTION_ID \
  --confirm 'DEPLOY LAB CANDIDATE'
```

Recovery accepts only this installation's protected, incomplete journal and
validates the saved path set, data and previous payload. Do not delete the marker,
edit the journal to `active`, overwrite a snapshot, or reset release admission
state to escape a failed check. Terminal `active` or `rolled_back` journals are
not accepted as arbitrary downgrade commands.

The journal and filesystem sync calls support interrupted-process recovery.
They are not physical power-loss certification. A crash after startup is allowed
but before final health acceptance still requires checking the journal and live
state; this tool does not provide unattended fleet recovery. Use an isolated
maintenance window without production client traffic: rollback cannot undo
external CoA/controller effects or promise preservation of new client writes
accepted during a failed candidate's health window.

## Scope and validation

Successful digest-only lab activation writes `lab-deployment.json` with
`signature_verified: false`. Signed mode records true only after real admission
and reverification. Both modes keep `production_activation_authorized: false`.
`BUILD_COMMIT` identifies the installed source. The production Release Security
endpoint remains `not_admitted` without a genuine signed admission receipt.
This deployment does not remediate host OS/snap findings, satisfy Store/IANA
requirements or certify physical devices, HA, SLOs or a 30-day soak.

Run the deployment contract suite on Linux before operating the VM:

```sh
python3 -m unittest discover -s scripts -p test_deploy_lab_release.py -v
```

It checks archive identity, stale/tampered evidence, migration/health failures,
snapshot corruption, interruption recovery, retained failed state, startup
interlocks and the real OS lock. Service commands in these unit tests are fixtures;
actual deployment and live application checks must be recorded separately.
