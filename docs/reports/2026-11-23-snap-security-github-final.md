# Final implementation, regression and release assessment - 2026-11-23

**Regression CI and PostgreSQL: PASS. Dependency security: FAIL / BLOCKED.
Production release: BLOCKED. NAS-0116 and NAS-0008: Partial.**

Published collector commit [`e8cd3bba39765ab41c4111ef40783123f2a3497e`](https://github.com/bikra1998m/aegisnas-pi4/commit/e8cd3bba39765ab41c4111ef40783123f2a3497e)
and corrective source commit [`e42e770c99021e5f4d8ea1ec18b935c426725a17`](https://github.com/bikra1998m/aegisnas-pi4/commit/e42e770c99021e5f4d8ea1ec18b935c426725a17)
on `codex/roadmap-checkpoint-20261105`. Current hosted workflows: [CI](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/45152083553); [Release candidate security](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/45152083619); [PostgreSQL runtime compatibility](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/45152083613).
The security workflow failed for the documented SAML advisory; it was not waived.
The complete final-source regression suites below were separately executed.

| Executed scope | Result |
| --- | --- |
| Windows Go 1.26.11 full suite | PASS: 1,511 test/subtest events; 6 SKIPPED; zero failures |
| Hosted Ubuntu Go 1.26.11 full suite | PASS: 1,512 test/subtest events; 5 SKIPPED; zero failures |
| Windows Python | PASS: 137; 17 explicit skips; 154 total |
| Actual Ubuntu VM Python / hosted Ubuntu Python | PASS: 154 each; zero skips |
| Browser / frontend build on pinned Ubuntu 24.04 | PASS: 37 tests; zero failures, skips or flaky results; build passed |
| PostgreSQL 14 and 18 runtime/migration suites | PASS: 181 test/subtest events each |
| Actual SQLite-to-PostgreSQL CLI fixtures | PASS: 16 checks each, 181 tables verified on both versions |
| Real hosted FreeRADIUS/PostgreSQL packet fixture | PASS: 117 checks |
| Legacy / authenticated recovery CLI fixtures | PASS: 37 / 24 in ordinary CI |
| Existing deployed VM services/API/FreeRADIUS | PASS: 21 checks; deployed commit remains 7004511 |
| Mounted snap scans | 17 collected; 3 BLOCKED inventories; all 20 coverage/security gates BLOCKED |
| Snap blocking matches | 7 HIGH occurrences, 3 distinct IDs; 2,614 source-attribution gaps |
| Fresh host OS dpkg scan | BLOCKED: 18,519 HIGH/CRITICAL occurrences, 1,717 distinct IDs across 23 packages |
| Clean committed-source dependency gate | FAIL / BLOCKED: 4 SAML finding records, 1 distinct advisory, across two architectures |
| npm audit / dependency inventories | PASS: zero npm findings; 65 Go and 184 npm components inventoried |
| Shipped-entrypoint static symbol analysis | Executed for Linux AMD64/ARM64; 2 function-level finding traces; not exploit validation |
| Candidate archive builds and real trusted signing | SKIPPED after failed prerequisite; no new admitted or signed candidate |
| Production activation/rollback and physical certification | NOT TESTED; release BLOCKED |

The first hosted run exposed runner drift: `ubuntu-latest` selected Ubuntu 26.04,
which locked Playwright 1.59.1 does not support. The browser jobs now explicitly
select Ubuntu 24.04. The original browser attempt failed before running tests;
its log and workflow result are preserved, separate from the passing rerun.
GitHub documents the [runner migration](https://github.blog/changelog/2026-09-17-ubuntu-26-generally-available-and-latest-migration/).

The initial dependency gate recorded eight findings from two advisory IDs.
Updating `go.mod`, `go.work` and the developer instructions to Go 1.26.11 removed
[GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859) from both Linux targets.
The remaining [GO-2026-6909](https://pkg.go.dev/vuln/GO-2026-6909) affects crewjam/saml
0.5.1 and has no known fixed version in the advisory. Module and package findings
on two architectures are four records, not four vulnerabilities. All installed
package findings remain blocking under the unchanged policy. The additional
symbol analysis covers `./cmd/aegis-admin-api` without tests; traces and limitations are in
[the exact result data](2026-11-23-snap-security-github-results.json). Static reachability is not
proof that an exploit occurred or that every deployed configuration is exposed.
The actual admin SAML callback calls `ServiceProvider.ParseResponse`; a reviewed
upstream correction or independently reviewed remediation is still required.
No dependency was renamed, removed from inventory or waived to obtain a pass.

An offline decoder probe on the actual dependency accepted both a proper SAML
NameID and a NameID in a foreign XML namespace. This reproduces the parser
behavior only: no signed assertion, network request or login was attempted.
The pinned source has unguarded Subject/Conditions pointer dereferences, while
the advisory prose mentions an Issuer pointer; the source and upstream issue
are the basis for this implementation assessment. No panic or live login bypass
was claimed as tested. Remediation needs namespace-aware decoding, safe missing-
field rejection, signed positive/negative assertion tests and independent review.
The current NAS-0116 dependency-remediation checkbox has been reopened; its
November 5 clean scan remains a historical result, not current acceptance.

Current Windows Go wall time: 1930.350s.
That includes automatic toolchain setup/build on the shared local machine;
it is not a comparison against a warm-cache performance baseline.
The two hosted conversion fixtures took 9.041s and
6.150s. They contain 181 mostly empty tables and
109 rows; these are functional fixture timings, not
production throughput, capacity or RPO/RTO qualification. The local/VM report
contains actual collector timings and individual HTTP smoke measurements.

Five full-Go-suite skips remain explicit: TestSQLitePostgreSQLConversionLive, TestPostgreSQLLiveMigrationsAndRollback, TestPostgreSQLAccountingLiveFixture, TestPostgreSQLModuleLiveFixture, TestLiveIANAAssignment.
Windows additionally skips `TestRecoveryLinuxTrustBoundary`, for six skips in
that run; it does not certify Linux trust-boundary behavior.
Separate PostgreSQL and FreeRADIUS jobs provide their actual fixture evidence;
they do not relabel full-suite skips. Windows Python also retains its 17 platform
skips. The full VM Python result and final-policy replay cover the collector;
the later Go/compiler correction is validated by Windows and hosted Ubuntu suites,
not described as a deployment or a new full VM Go run.

No production deployment, VM package update, reboot or service restart occurred.
Eight service identities remained unchanged during the bounded live collection.
The final read-only check after host OS collection also matched all eight.
The deployed readiness API reported five blockers, four warnings, 17 degraded
checks and 68 passing checks. Its healthy API response does not mean readiness.
The five deployed blockers are outbound CoA/disconnect, multi-service accounting
correlation, identity-source failover, machine/user authentication correlation,
and secret providers. These are the existing deployment's observations, separate
from the candidate dependency/security gate.
Repeated kernel-advisory matches across installed headers, modules and tools
dominate the host OS count. These are not 18,519 independently reachable runtime
defects. The package ledger includes installed and scanner-reported fixed
versions; package removal/upgrade, boot selection and runtime qualification
remain separate maintenance work.
Unsigned candidate archives were not built in the failed release workflow;
ordinary CI did build the Go services and frontend. Actual trusted signing and
production admission/activation are not claimed.

Roadmap remains **90 Complete / 21 Partial / 24 Missing**. NAS-0116 is first
unfinished. NAS-0008 is the next independent Partial track; NAS-0099 depends on it.
Telecom NAS-0092-0097 remain Partial. Complete means the historical engineering
classification, not current physical/production certification of every feature.
Remaining work includes reviewed SAML remediation, OS/snap remediation, independent
binary-to-source mapping, all language/unmounted/base/content coverage, firmware
and image binding, authenticated coordinated activation/restore, governance,
trusted signing/Store identities, PostgreSQL cutover/HA/soak and hardware acceptance.
These are a mixture of software and external prerequisites, not solely missing
credentials. This checkpoint does not complete all 135 milestones.

Exact changes: four collector implementation/test files, seven guides/checklists/
roadmap files, two workflow edits and two Go version declarations, plus reports.
See [the 15-path source ledger](2026-11-23-snap-security-changes.csv). All 178 pre-existing reports
remain byte-identical. Root `main` stays at `7004511cfbea5f30d53db9b6ac768e059d7cfaf1` with its
unrelated local changes and empty index; the isolated publication worktree is used
for ordinary commits/pushes. The follow-up reports are documentation-only and do
not redefine the tested source commit.

See [historical reconciliation and preserved failures](2026-11-23-snap-security-implementation.md),
[Windows/VM/security measurements](2026-11-23-snap-security-readiness.md),
[all 135 roadmap rows](2026-11-23-snap-security-milestones.csv),
[raw scan evidence hashes](2026-11-23-snap-security-evidence.json),
[hosted/final evidence hashes](2026-11-23-snap-security-final-evidence.json), and
[the mounted-snap operator guide](../mounted-snap-security.md).
