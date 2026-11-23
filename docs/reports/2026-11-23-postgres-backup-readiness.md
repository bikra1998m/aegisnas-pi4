# PostgreSQL backup continuation - 2026-11-23

**Local/VM backup implementation: PASS. NAS-0008/NAS-0116: Partial.
Production release: BLOCKED.**

Final update: full Windows and hosted regression suites and both PostgreSQL jobs
passed on `daab950d7990742613a037bc70d38375ae2f75d2`. The dependency security workflow remains
FAIL / BLOCKED for GO-2026-6909. See [final validation](2026-11-23-postgres-backup-github-final.md)
for completed counts, exact hosted versions and certification limits.
Preparation observations below retain their original time/scope.

Created authenticated encrypted PostgreSQL logical-backup and staging commands.
The exported snapshot is shared by the manifest counts and native pg_dump. The
tool never migrates/seeds a source, restores an existing database or activates
services. A distinct format/domain preserves the existing SQLite wire format.
Secrets use configured references and a private child password file. Unsupported
coverage, warnings, changed tools, incomplete visibility and unsafe paths fail.

| Current completed execution | Result |
| --- | --- |
| Windows upgrade and admin CLI contracts | PASS: 113 test/subtest events; one Linux trust-boundary SKIPPED |
| Final Linux upgrade contract binary on actual Ubuntu VM | PASS: 78 test/subtest events; zero skips |
| Windows PostgreSQL 18.6 actual CLI/dump/restore with TLS | PASS: 41 checks |
| Ubuntu VM PostgreSQL 14.24 legacy compatibility fixture with TLS | PASS: 41 checks |
| Actual transient systemd environment/file DSN providers | PASS: 5 checks, including missing-file fallback rejection |
| Windows Python suite | PASS: 137; 17 explicit platform skips; 154 total |
| Existing deployed VM services/API/FreeRADIUS | PASS: 21 checks; deployed commit remains 7004511 |
| Deployed service continuity | PASS: eight identities unchanged |
| Full current Windows Go / Linux ARM64 cross-build | RUNNING / PASS at preparation; final report records completed results |
| Current-source hosted Go/browser/PostgreSQL/release workflows | NOT TESTED at preparation; final report records executed outcomes |
| Production activation/rollback, PITR/retention, HA/soak and physical hardware | NOT TESTED; release BLOCKED |

Both database fixtures compare all 182 ordinary tables: 181 application tables
plus one deliberately added non-system-schema table. Every row/content digest
matches after restoration; large-object bytes and deleted-ID sequence high water
are checked. A row committed after the exported snapshot is correctly excluded
from both inventory and restore. Data preservation is verified after removing
only that explicit fixture write. Restore uses a newly created database and a
restricted role, omitting owner/ACL/comment application; that does not certify
production privilege recovery. No actual NAS database was used for these writes.

Actual backup-command timings including the deliberate lock/concurrent-writer
coordination were 5.223s on Windows and 1.946s on Ubuntu.
Whole CLI fixtures took 69.092s / 14.552s.
Dump sizes were 927,135 /
909,154 bytes. These are small functional
fixtures, not appliance capacity, sustained throughput or RPO/RTO qualification.

The systemd checks ran real transient units as bikram against the isolated TLS
cluster. Environment and file references both produced authenticated backups;
the file case ignored an invalid environment alternative. A missing file failed
despite a valid environment DSN. Output ownership/permissions and receipt hashes
were checked. No production unit was edited or restarted.

The supplied archive's earlier streaming reconciliation remains applicable; it
was not reread or used to undo later work. Original requirements retained here
are conservative security gates, authenticated recovery, source preservation,
real PostgreSQL execution and explicit certification limits. A changed assumption
is PostgreSQL 14's November 12 end-of-life. It is retained for legacy compatibility,
not production endorsement; see [upstream support policy](https://www.postgresql.org/support/versioning/).
Current supported patch releases and actual hosted versions are separate from
the retained local 14.24/18.6 tool epochs.

The release gate remains BLOCKED for the prior SAML advisory and OS/snap/full-image,
signing, governance and activation gaps. Current dependency scans follow publication.
The earlier same-day OS scan is historical; its three input hashes are unchanged:
True. No OS packages were upgraded or scan
results relabeled as newly executed. See [prior security assessment](2026-11-23-snap-security-github-final.md).

Roadmap remains **90 Complete / 21 Partial / 24 Missing**. NAS-0116 is first
unfinished; NAS-0008 is the next independent Partial track. NAS-0099 depends on
NAS-0008 and telecom NAS-0092-0097 remain Partial. Completed labels are engineering
classifications, not certification of all environments. Scheduling, retention,
global/config/key restoration, final synchronization/cutover, production SQL/service
acceptance, managed/PITR backups, HA/outage/soak and security review remain open.

Root main remains `7004511cfbea5f30d53db9b6ac768e059d7cfaf1` with an empty index and prior local work.
Publication parent is `fabe6cefc4060ec89742a3fe609035d0152f74c8`. All 190 earlier reports remain
byte-identical. Only the explicit continuation paths are copied to the existing
development worktree for ordinary commit/push; no reset, force push or main merge.

See [implemented changes and retained failures](2026-11-23-postgres-backup-implementation.md),
[exact results](2026-11-23-postgres-backup-results.json), [15-path change ledger](2026-11-23-postgres-backup-changes.csv),
[all 135 roadmap rows](2026-11-23-postgres-backup-milestones.csv), [raw evidence hashes](2026-11-23-postgres-backup-evidence.json),
and [operator guide](../postgresql-encrypted-backups.md).
