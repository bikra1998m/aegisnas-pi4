# Authenticated offline recovery and signed Ubuntu deployment

Implementation commit `b9fdbf38dc26fa713b7c5d57280f0df3866efea9` is committed to
GitHub and running as a signed, admitted release on the existing Ubuntu VM.
All five hosted runs passed. **61 live checks**, authenticated browser flows and
the six checked core-table comparisons passed after deployment; schema remains 103.

This completes the recovery implementation and deployment sub-items described
below. The 135-item roadmap remains **90 Complete / 22 Partial / 23 Missing**.
Complete is the retained engineering classification, not fresh certification of
every production acceptance criterion. All roadmaps are not complete, and NAS-0116
remains the first unfinished milestone.

## Recovery behavior

The former rollback function wrote a restored config and SQLite database from a
raw ZIP while other services could still hold the database open. Matching schema
numbers did not establish safe quiescence or authenticate the archive. SQLite
documents the [risk of replacing an open database](https://www.sqlite.org/howtocorrupt.html#_unlinking_or_renaming_a_database_file_while_in_use).

The live restore API now returns HTTP 409 before reading or spooling its upload.
The old raw ZIP restore CLI is blocked, and the Ubuntu helper rejects both
`--apply` and `--force-offline` before creating output. The Backups page retains
package inspection and removes the live restore action. Its browser regression
also verifies that an older server response cannot re-enable the action.

The new `restore-sealed-upgrade-rollback-package` command requires an independently
approved encrypted archive, its exact digest, recovery key/context and explicit
offline confirmation. It checks protected destinations, SQLite sidecars, actual
configuration and database paths, integrity, manifest/actual/runtime schemas and
reported external secret references. Wrong keys, contexts, digests, tampering,
redirected paths, incompatible schemas and missing references block before
replacement. The command retains private safety copies and compensates for an
ordinary replacement failure. A Go fixture injects failure after database
replacement and verifies restoration of the original database/configuration.

Every database client must already be stopped. Sidecar absence does not prove
quiescence. This command does not install or authorize a release, coordinate
services, reset the admission sequence or provide a power-loss-safe transaction.
External secret/key/certificate material is not included in the SQLite archive;
reference availability does not certify its historical value. See the
[operator procedure and limitations](../authenticated-offline-restore.md).

## Executed validation

| Check | Result |
| --- | --- |
| Full hosted Go suite | 1,658 pass events, 5 explicit skips, 0 failures |
| Hosted Python contracts | 200 passed, 0 skipped |
| Hosted browser suite | 38 passed |
| Windows recovery/API Go regressions | Passed, including rejection and replacement-failure compensation |
| Built Windows CLI fixture | 36 passed, 1 Linux-permission check skipped |
| Signed candidate CLI on Ubuntu | 37 passed, 0 skipped |
| Ubuntu admission/deployment contracts | 109 passed, 0 skipped |
| Root execution of raw helper guards | Syntax and both activation-option rejection checks passed |
| Live installed-system checks | 61 passed |
| Live browser | Login, dashboard, admission display, recovery inspection and logout passed |

Go parent/subtest events are not unique features. The five explicit skips are live
SQLite-to-PostgreSQL conversion, live PostgreSQL migration, two live PostgreSQL
RADIUS fixtures and live IANA assignment. Separate PostgreSQL workflow fixtures do
not relabel those suite skips. Windows does not certify Linux permissions or
Windows ACL policy. Deployment unit tests use fake service commands; actual VM
activation and live evidence are recorded separately.

All runs qualify implementation commit `b9fdbf3`:
[CI](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/47831750058),
[PostgreSQL](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/47831749989),
[protocol fuzzing](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/47831750023),
[candidate security](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/47831750085),
and [trusted signing/admission](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/47831890381).
The final evidence commit changes documentation and assessments only.

The first local compile required an explicit size-type conversion. The first
Windows CLI fixture retained a Python SQLite connection after its context manager
committed; Windows refused database replacement. The fixture now explicitly closes
every connection before restore. Corrected reruns passed. Interrupted runs without
completion receipts remain partial evidence and are not counted as successes.
Original failed and interrupted logs are retained.

## Signed candidate and VM activation

The trusted manual main run produced release sequence **17**. Both AMD64 and ARM64
archives received provenance and SBOM attestations, passed policy-bound admission
and staged reverification, and rejected altered copies. The downloaded admission
receipt ZIP matches GitHub's recorded digest. The AMD64 archive installed here has
SHA-256 `53a800f3913c92b8f3a8276542457c85d2826dd9a96415e7a2ddf9cac5ad0887`.
The archive came from the run's packaging artifact before attestation; verification
authenticated those exact bytes afterward. The artifact name alone is not evidence
of a signature.

Fresh public verification material was collected and pinned. On the VM, genuine
admission and reverification passed in an isolated network namespace without
GitHub credentials. The existing admission store was reused: its sequence advanced
from 14 to 17 and its state identity was preserved. It was not reinitialized.
The admitted candidate's actual CLI then passed the 37-check Ubuntu recovery
fixture against disposable data before activation.

Transaction `20261207T135707Z-62c8418d` completed at
`2026-12-07T13:57:31.406400Z`. The protected deployment toolset
`/opt/aegisnas/deploy-tools/0d75fd1ee5207909` performed admission, migration rehearsal,
quiescing, checked snapshots, payload switching, post-migration reverification and
health acceptance. This was a successful activation; no failed live recovery was
deliberately induced. The earlier December 1 rollback drill remains historical
evidence with its original scope.

All six previously active application services, FreeRADIUS and dnsmasq are active.
Previously inactive AI/telemetry services remained inactive. Live checks confirmed
running binary hashes, UI/assets, health endpoints, authorization, RADIUS permissions
and invalid-PAP rejection, the admission pointer, sequence preservation and the
disabled restore API. Browser checks recorded no page errors or server errors.
The four protected secret references remain ready, with no inline sources.

The six core tables match the new transaction's pre-deployment snapshot: local
users 2, roles 4, vouchers 0, bandwidth profiles 4, portal profiles 1 and identity
sources 3. Database integrity passed before and after; schema stayed at 103.
This is scoped core-data preservation, not a claim that operational audit/session
tables stop changing after services restart. Completed maintenance helpers were
stopped, and protected snapshots and journals remain on the VM.

Release Security reports `admission_recorded`, a matching running API binary and
signature verification recorded at admission. It correctly keeps
`signature_reverified: false` for the page itself. Fresh cryptographic verification
was performed by the admission tools, not by every API/page read.

## Remaining roadmap gates

Production readiness still reports **4 blocked, 4 warned, 17 degraded and 69 passed**.
The blocked checks concern outbound CoA/disconnect, multi-service accounting,
identity failover and machine/user EAP correlation. This work does not enable
production authentication policies merely to change their displayed status.

NAS-0116, NAS-0133 and NAS-0134 remain Partial. Coordinated authenticated production
activation, other installer/restore/HA entry points, durable whole-appliance recovery,
external secret/key recovery, PostgreSQL/PITR/geo-DR, retention/RPO/RTO and physical
power-loss acceptance remain unfinished. Lab deployment snapshots are protected
plaintext integrity records, not complete authenticated production recovery.

Full OS/snap/firmware/image inventory and remediation, release governance,
independent review, cluster/telecom work, authoritative corpora, physical Raspberry
Pi/vendor labs and sustained soak also remain open. No new OS or full-image scan
or physical certification is claimed here. Fresh binary dependency gates passed.

See [results](2026-12-07-authenticated-restore-results.json),
[evidence hashes](2026-12-07-authenticated-restore-evidence.json),
[implementation changes](2026-12-07-authenticated-restore-changes.csv), and
[all 135 milestone assessments](2026-12-07-authenticated-restore-milestones.csv).
No deployed snapshots, private keys, credential values or individual row digests
were committed. Earlier dated reports remain unchanged.
