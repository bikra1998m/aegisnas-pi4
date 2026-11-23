# Implementation and historical reconciliation — 2026-11-23

Continued from published development commit `e59667fec37004391572a82c3f4bda9c5a019c7f`;
root main/index were preserved. The November 5 entry inventory had 1,453 source
paths and 178 existing reports. November 23 recovery found only the expected
in-progress collector/guide edits; no unrelated file was overwritten. The root
had 511 status entries at recovery and no staged files. Exact changes are in
[the ledger](2026-11-23-snap-security-changes.csv).

New implementation: reusable Linux mount/loop binding and bounded command runner;
independent blob checks; strict package/distro/schema validation; pinned Trivy and
native Syft/Grype collectors; fresh immutable database checks; ambient filter and
ignore removal; retained raw output; explicit unsupported coverage. Automated
contracts cover changed blobs/databases/tools, invalid source identities,
unsupported/empty inventories, stale nanosecond timestamps, dangerous mounts,
ignored/unfixed findings, missing distro/source attribution and output limits.
Existing CI automatically discovers the additional Python tests.

The final unsupported-package-type guard was followed by full Windows/Ubuntu
Python reruns. Replaying the final policy over all 17 accepted real inventories
preserved their BLOCKED decisions. External scanners were not repeated for this
additive guard; batch2 input hashes retain the exact earlier collector source.

Preserved unsuccessful attempts:

- November 5 Ubuntu Python fixture initially omitted existing shell/snap/go.mod
  fixtures: 133 tests, three failures and two errors. Supplying those files made
  133 pass; no product workaround was used.
- Trivy's nanosecond timestamps initially failed on Python 3.10. All 20 initial
  attempts were blocked before package scans. The parser now accepts strict
  RFC3339Nano without weakening freshness. Corrected November 5 scans executed
  but all remained blocked because snaps omit normal package-manager databases.
- A premature evidence fetch encountered the intended private-directory permissions.
  Completed results were recovered later; no permissive product change was made.
- The first native catalog tests had three failures caused by Windows short-path
  fixture aliases; canonical fixture paths fixed them. The live Syft prototype
  rejected a cataloger name where a tag was required; the final command uses the
  verified `snap` tag. One local output-reader attempt also failed on console
  encoding; raw UTF-8 stderr was preserved.
- The initial real native core22 prototype inventoried 264 packages and returned
  zero matches because Grype did not recognize ubuntu-core. Its apparent clean
  vulnerability result is rejected as incomplete, not counted as clearance.
  Final code explicitly maps proven Core base identities, verifies the scanner's
  selected distro, and blocks missing binary-to-source attribution. Corrected
  scans detect blocking matches. Original false-clearance evidence is retained.
- The first November 23 batch stopped when a current snapd revision differed from
  the old manifest. Snapd 20671 was replaced by 28332 before this continuation.
  A new independently recorded digest was added; the 19 retained expected blob
  digests are rechecked by the collector. No snap refresh/removal was performed.
- The fresh host OS scanner completed all commands, but its Windows summary
  reader failed on a non-ASCII advisory with the default code page. Explicit
  UTF-8 parsing recovered the unchanged hashed raw outputs. The original
  failure remains in the evidence manifest; the scanner was not rerun.

Private raw evidence is under `.tmp/snap-security-20261105/` and
`.tmp/snap-security-20261123/`. Current results and historical epochs are separated.
The supplied archive was previously streamed read-only: 560,372,183 bytes,
169,946 records, zero parser errors, SHA-256
`a50a2633f7670a564524487d9edbe6cc650e7bdfc33f1dd9748e9b6cde4c3361`.
See [the original historical reconciliation](2026-10-15-history-reconciliation.md).
It was not reloaded or used to undo later work.

Requirements retained: AAA/NAS scope; stable feature/dependency IDs; real
interoperability distinct from configuration persistence; conservative evidence
gates; source and image identity; operational recovery and physical qualification.
Changed assumptions: file inventories and generic OS rootfs scans do not enumerate
stripped snap package metadata; zero matches without distro attribution are not
clearance; an 18-day-old database is not current security evidence. The native
collector addresses discovery and matching while keeping coverage gaps blocked.

NAS-0116 remains Partial. Pending software includes complete source/dependency
attribution, language/unmounted artifact coverage, artifact-to-image binding,
exception/retention governance and coordinated authenticated activation/restore.
Trusted signing, publisher/model identities, independent security review and
hardware qualification remain external prerequisites. NAS-0008 conversion,
PostgreSQL backup/service/HA/outage/soak and production cutover acceptance remain
open. This continuation does not certify all 135 roadmaps or deploy a candidate.

Final verification follow-up: fresh hosted checks exposed Ubuntu runner drift and
two Go advisory IDs after the original checkpoint. Go 1.26.11 removes the standard-
library finding; pinned Ubuntu 24.04 restores the locked browser test environment.
GO-2026-6909 remains blocked, has a static admin SAML call path, and its namespace
behavior was reproduced only in an offline decoder. The dependency-remediation
checklist item was reopened. Historical clean scans do not establish current
acceptance. See [final source, regression and security evidence](2026-11-23-snap-security-github-final.md).
