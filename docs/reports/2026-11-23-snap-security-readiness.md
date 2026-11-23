# Snap security continuation — 2026-11-23

**Collector implementation/tests: PASS. Full package/image clearance: BLOCKED. NAS-0116: Partial.**

Final update: regression CI and PostgreSQL passed on `e42e770c99021e5f4d8ea1ec18b935c426725a17`;
the dependency security workflow remains FAIL / BLOCKED for GO-2026-6909.
See [final validation](2026-11-23-snap-security-github-final.md) for compiler remediation,
current full-suite counts and retained failed attempts. Preparation entries
below describe their earlier observation point.

Implemented mounted-snap evidence collection tied to the read-only squashfs mount,
loop backing blob and independent digest. The native Syft/Grype path reads shipped
snap package manifests. The Trivy path supports conventional package databases.
Both retain a BLOCKED release gate and reject missing/incomplete security evidence.
No production deployment, installed-package remediation or service restart was performed.

| Current executed scope | Result |
| --- | --- |
| Full Windows Python suite | PASS: 137 passed, 17 explicit platform skips, 154 total |
| Full Ubuntu Python suite, actual VM | PASS: 154 passed, zero skips |
| Native collectors on 20 current mounted revisions | {'BLOCKED': 3, 'PASS': 17}; all 20 vulnerability/coverage gates BLOCKED |
| Snap manifest inventory | 2614 declared package records across revisions; not deduplicated runtime components |
| Blocking snap matches | 7 occurrences; 3 distinct advisory IDs; source attribution remains incomplete |
| Wrong digest, non-mount directory, stale real Trivy DB | PASS: all three rejected |
| Fresh host OS inventory/scan | Executed; BLOCKED: 18,519 blocking occurrences, 1,717 distinct IDs |
| Existing deployed services/API/FreeRADIUS probe | PASS: 21 checks; separate from candidate deployment |
| Current VM service continuity | PASS: all eight service identities unchanged during this continuation |
| Current-source hosted Go/browser/PostgreSQL/build/dependency checks | NOT TESTED at preparation; final publication report will record actual results |
| Production activation/rollback, real trusted signing, firmware/hardware certification | NOT TESTED; release BLOCKED |

The native scan pins Syft 1.57.2 / schema 16.1.13 and Grype 0.122.1 / valid database
schema 6. Tools were privately downloaded from official release assets and checked
against published SHA-256 digests. No system package was installed. Checksums do not
establish publisher assertion or builder certification. Tool/database identity,
freshness, command output hashes and before/after mount/blob checks are retained.

The current manifest database was built on 2026-11-23T06:28:32Z.
Ubuntu Core 22/24 bases use Canonical's documented Ubuntu 22.04/24.04 mapping,
only when base-manifest provenance agrees. The returned scanner distro is checked.
All native Debian manifest entries still require independently validated binary-to-
source package attribution, so zero matches cannot clear them. Application snaps
with missing distro metadata remain blocked without borrowing the host/build OS.
Language libraries, unmounted revisions, content/base relationships and complete
image binding remain open. Findings are not claims of runtime reachability.

Current timings: Windows Python 50.731s; Ubuntu Python 2.381s.
The 20 real snap invocations totaled 438.199s, at low CPU/I/O
priority. These are collector timings, not NAS throughput, capacity or service SLAs.
The deployed HTTP samples range from 0.012004s to 5.260150s;
they are small smoke-test samples, not load/latency qualification.

All previous reports remain intact. November 5 results are historical, including
the full Go/browser/PostgreSQL checkpoint and the original OS scan. The freshly
executed host OS report above supersedes its advisory counts for this epoch.
The VM had new service start times on November 23 entry; cross-epoch identity
comparison is not presented as current continuity evidence.

Roadmap remains **90 Complete / 21 Partial / 24 Missing**. NAS-0116 is first
unfinished in dependency order. NAS-0008 remains the next independent Partial
track; NAS-0099 depends on it. Telecom NAS-0092–0097 remain Partial. Remaining
work includes software, source attribution, governance, trusted signing, secure
activation/recovery and physical/vendor infrastructure; it is not all blocked
solely by credentials. Complete labels are historical engineering classifications.

Root main remains `7004511cfbea5f30d53db9b6ac768e059d7cfaf1` with unrelated local changes and an
empty index. Development parent is `e59667fec37004391572a82c3f4bda9c5a019c7f`. Publication
uses the existing isolated worktree and ordinary push, with no reset or force push.
The source was not yet committed when these preparation observations were written.

See [implementation/history reconciliation](2026-11-23-snap-security-implementation.md),
[all exact results](2026-11-23-snap-security-results.json), [snap matrix](2026-11-23-snap-security-snap-matrix.csv),
[snap findings](2026-11-23-snap-security-snap-findings.csv), [host OS packages](2026-11-23-snap-security-os-blocking-packages.csv),
[exact code/document changes](2026-11-23-snap-security-changes.csv), [all 135 milestones](2026-11-23-snap-security-milestones.csv),
[raw evidence hashes](2026-11-23-snap-security-evidence.json), and [operator guide](../mounted-snap-security.md).
