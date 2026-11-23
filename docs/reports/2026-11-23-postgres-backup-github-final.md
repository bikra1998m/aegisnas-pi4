# Final PostgreSQL backup implementation and release assessment - 2026-11-23

**Regression CI and PostgreSQL: PASS. Dependency security: FAIL / BLOCKED.
NAS-0008 and NAS-0116: Partial. Production release: BLOCKED.**

Source [`daab950d7990742613a037bc70d38375ae2f75d2`](https://github.com/bikra1998m/aegisnas-pi4/commit/daab950d7990742613a037bc70d38375ae2f75d2)
is pushed to `codex/roadmap-checkpoint-20261105`. Hosted runs: [Release candidate security](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/45190339306); [PostgreSQL runtime compatibility](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/45190338795); [CI](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/45190338849).
The final documentation follow-up does not change tested code or redefine that SHA.

| Executed scope | Result |
| --- | --- |
| Full Windows Go 1.26.11 suite | PASS: 1,544 test/subtest events, 6 SKIPPED, zero failures |
| Full hosted Ubuntu Go 1.26.11 suite | PASS: 1,545 test/subtest events, 5 SKIPPED, zero failures |
| Windows / hosted Ubuntu Python | PASS: 137 + 17 SKIPPED / 154 + zero skips |
| Actual Ubuntu VM upgrade contracts | PASS: 78 test/subtest events, zero skips |
| Browser / frontend build | PASS: 37 tests, no failures/skips/flaky results; build passed |
| PostgreSQL 14/18 runtime/migration suites | PASS: 181 test/subtest events each |
| Existing conversion CLI on both versions | PASS: 16 checks each, 181 table digests/counts |
| New hosted encrypted backup/restore CLI | PASS: 36 checks each on PostgreSQL 14.25 and 18.7 |
| Native Windows / Ubuntu backup fixtures with verify-full | PASS: 41 each on PostgreSQL 18.6 / 14.24 |
| Real systemd environment/file DSN providers | PASS: 5 checks, including refusal of missing-file fallback |
| Real FreeRADIUS/PostgreSQL packet fixture | PASS: 117 checks |
| Existing legacy / authenticated SQLite recovery CLI | PASS: 37 / 24 checks in ordinary CI |
| Linux ARM64 cross-build | PASS: 10 command binaries including the registry generator; ELF architecture and hashes verified; hardware execution NOT TESTED |
| Existing deployed VM services/API/FreeRADIUS | PASS: 21 checks; eight service identities unchanged |
| Clean committed-source dependency gate | FAIL / BLOCKED: four records for one SAML advisory across two architectures |
| npm audit / inventories | PASS: zero npm findings; 65 Go and 184 npm components inventoried |
| Release archives, actual trusted signing/admission | SKIPPED after failed prerequisite; no signed candidate produced |
| Production activation/rollback, PITR, HA/soak and physical certification | NOT TESTED; release BLOCKED |

The new commands export a read-only snapshot using native pg_dump and authenticate
the encrypted artifact before staging. Metadata counts and dump share one exported
snapshot. Every fixture compares all 182 ordinary tables: the 181 application
tables plus a deliberate extra schema/table. It verifies large-object contents,
sequence high-water behavior, concurrent writes, wrong keys/contexts/digests,
tampering, collisions, restricted visibility and unsupported coverage. Restores
go only into newly created disposable databases. They omit owner/ACL/comment
application under the restricted role, not a production privilege-restoration test.
The application schema stays 103 and the prior SQLite format stays compatible.

Hosted backup fixtures use isolated loopback plaintext connections with the
explicit lab override. Their `tls_tested` value is false. TLS verify-full,
wrong-root/hostname rejection and a conflicting secret URI sslmode were actually
tested on Windows and the Ubuntu VM. Real transient systemd units then validated
environment and file references, private output ownership/permissions and no
fallback from a missing file. No production unit was edited/restarted and no
production database migration, restore or cutover occurred. Smoke requests can
produce ordinary audit records; the data-preservation assertions above concern
the disposable databases. The deployment remains on commit
`7004511cfbea5f30d53db9b6ac768e059d7cfaf1`.

PostgreSQL 14 is end-of-life; 14.24/14.25 results are legacy export/compatibility
evidence, not a production recommendation. Local 18.6 and hosted 18.7 are separate
tool epochs. Refer to [PostgreSQL support policy](https://www.postgresql.org/support/versioning/).
Parser admission of majors 14-19 is not certification of untested 15/16/17/19 targets.

The executed dependency gate still blocks
[GO-2026-6909](https://pkg.go.dev/vuln/GO-2026-6909) in crewjam/saml 0.5.1. The
four entries are module/package records on AMD64/ARM64, not four distinct CVEs.
The prior same-day static admin SAML call-path and offline namespace reproduction
remain historical evidence; affected source/dependency versions were not changed
by this backup work. No waiver, dependency renaming or false signature was used.
See [the earlier security assessment](2026-11-23-snap-security-github-final.md).

That earlier OS scan recorded 18,519 HIGH/CRITICAL package occurrences, 1,717
distinct IDs across 23 packages. Its OS/dpkg input hashes still match the VM.
It was not rerun or relabeled as current execution. Earlier mounted-snap evidence
recorded seven HIGH matches and incomplete source attribution. These are package
findings, not a claim that every occurrence is reachable. Full image/firmware,
trusted signing, governance, coordinated activation/recovery and independent
review remain release prerequisites. New containers/private tool copies are
test fixtures and do not remediate the deployed OS or establish image certification.

Performance measurements: full Windows Go wall time was
2248.028s under shared-machine activity;
the separate ARM64 build took 256.372s. Hosted backup/restore fixtures
took 10.970s (14.25) and 7.222s (18.7).
The [local report](2026-11-23-postgres-backup-readiness.md) has native command times and dump sizes.
These small fixtures and build timings are not sustained NAS throughput, capacity,
production SLOs or RPO/RTO certification. Native pg_dump controls its own SQL session
timeouts; the process deadline and explicit table-lock bound constrain it. Application
statement timeout inheritance is not claimed inside pg_dump.

Full-suite skips stay explicit: TestSQLitePostgreSQLConversionLive, TestPostgreSQLLiveMigrationsAndRollback, TestPostgreSQLAccountingLiveFixture, TestPostgreSQLModuleLiveFixture, TestLiveIANAAssignment.
Windows also skips `TestRecoveryLinuxTrustBoundary`. Separate live fixtures do
not retroactively turn these skips into full-suite passes. Extra vendor/broadband/
DOCSIS targets passed as their own hosted steps and are not added to the full-suite
test/subtest-event totals. Earlier full VM Go/Python suites were not unnecessarily
repeated; this continuation executed the changed Linux contracts and actual CLI.

Preserved FAIL evidence includes the initial CLI constant type conversion error,
the Windows harness wrong-key/staging-path collision, the slow pre-batching fixture,
and Linux rejection of a group-writable ancestor in an old private tool cache.
The fixture paths and protected tool copy were corrected; the original files,
logs and conservative permission checks remain. See
[implementation/history reconciliation](2026-11-23-postgres-backup-implementation.md).

Roadmap remains **90 Complete / 21 Partial / 24 Missing**. Two NAS-0008 sub-items
now have implemented and executed evidence: authenticated logical backup/staging
and DSN secret references through real systemd units. NAS-0008 as a whole remains
Partial, alongside NAS-0116. NAS-0099 depends on NAS-0008; telecom NAS-0092-0097
remain Partial. Scheduling/retention/offsite storage, globals/config/key recovery,
supported historical release artifacts, final synchronization and activation,
production SQL/service/device acceptance, PITR/managed snapshots, HA/outage/soak,
pool benchmarks and independent security review remain open. The earliest independent
coverage tracks NAS-0121/0122 still need authoritative vectors and a comprehensive
fuzz/corpus/triage program. Remaining work includes software and external prerequisites;
this checkpoint does not complete all 135 milestones.

The source commit changes 21 paths: 15 implementation/test/workflow/documentation
paths and six preparation reports. See [the exact ledger](2026-11-23-postgres-backup-changes.csv).
All 190 earlier reports remain byte-identical. Root main stays at
`7004511cfbea5f30d53db9b6ac768e059d7cfaf1` with its local changes and empty index. The isolated
publication worktree is used for ordinary commits/pushes; no main merge, reset,
force push, production deployment, deployed-VM package update or VM reboot occurred.

See [operator guide](../postgresql-encrypted-backups.md),
[local and live results](2026-11-23-postgres-backup-results.json),
[hosted results](2026-11-23-postgres-backup-github-results.json),
[all 135 roadmap rows](2026-11-23-postgres-backup-milestones.csv),
[raw local evidence hashes](2026-11-23-postgres-backup-evidence.json), and
[final hosted/build evidence hashes](2026-11-23-postgres-backup-final-evidence.json).
