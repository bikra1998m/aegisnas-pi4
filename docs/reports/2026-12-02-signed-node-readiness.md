# Signed node admission, Ubuntu activation and secret references

The existing Ubuntu VM now runs the genuinely admitted `320356e` application,
with schema 103 and a matching installed admission record. **All 56 live checks
and authenticated browser flows passed**, both after activation and after a
separate secret-reference migration. The six checked core tables were preserved.
The secret migration reduced production-readiness blockers from five to four.

All four hosted workflows passed on implementation commit
`e67c5d17611eec962ad2dac98d880e3f5a0004cf`. The roadmap remains **90 Complete /
22 Partial / 23 Missing**. Complete is the retained engineering classification,
not certification of every production definition-of-done gate. NAS-0116 remains
the first unfinished milestone; all roadmaps are **not complete**.

## Source and deployment identity

| Item | Executed identity |
| --- | --- |
| Offline verification and signed activation implementation | `e67c5d17611eec962ad2dac98d880e3f5a0004cf` |
| Installed signed application | `320356ecdeacd2a86a349d2ed858d420f54db174` |
| Trusted signing run | [46659341284](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/46659341284) |
| AMD64 archive SHA-256 | `8858e2e502e872462461ac4888ab40dc04a77c97783321725db224ed77d5dbdb` |
| Persistent admission sequence | 14 |
| Activation transaction | `20261202T110312Z-a8873f76` |
| Activation finished, UTC | `2026-12-02T11:03:47.625496Z` |
| Database | SQLite, schema 103 before and after |

The application source and deployment-tool source are deliberately recorded
separately. Protected tools under `/opt/aegisnas/deploy-tools/452f17109c695845`
performed the activation. Their hashes match the tested implementation. The final
documentation follow-up corrects the tool's help text; it does not change its
execution logic. The earlier deployment/signing report remains a historical record
of the `9298eee` lab deployment before this signed activation.

## Real offline verification and activation

The new collector obtains public GitHub attestations and fresh trusted roots
without exporting credentials. The operator policy approves the repository and
owner numeric IDs, archive/source identity, material timestamp and SHA-256 hashes
of the bundle, roots and verifier. The verifier uses private copies, both required
predicates, the expected main workflow/source, GitHub-hosted builders and exact
certificate identity checks. Material and dependency freshness remain mandatory;
there is no unsigned or online fallback after an offline failure.

On the VM, pinned GitHub CLI 2.106.0 verified provenance and SBOM in an isolated
network namespace with empty CLI configuration and no GitHub credentials. Wrong
repository, ref, source, workflow and altered archive cases were all rejected:
**seven real positive/negative checks passed**. The full product admission and
staged-payload reverification commands also passed in the isolated namespace,
verifying 33 payload files and preserving the persistent sequence reservation.

An earlier private preparation attempt incorrectly decoded UTF-8 attestation JSON
using the Windows legacy code page, corrupting a transparency-checkpoint signature
marker. Cryptographic verification rejected it. The exporter now decodes HTTP
bytes explicitly as UTF-8 and preserves Unicode values in ASCII-escaped JSONL.
Regression tests cover that failure. Failed evidence was retained; signature
requirements were not weakened.

Signed lab activation then performed genuine admission, reverification before
maintenance, migration rehearsal, protected snapshots and reverification after
migration before service startup. It installed the current-release pointer only
after those checks. Policy, trust material and persistent sequence state live
outside the application rollback paths. Failure tests cover pointer restoration
and preservation of the sequence floor. The actual failed deployment/rollback
recorded in the earlier report was digest-approved lab execution; it is not
relabeled as a real signed rollback drill.

The six previously active application services, FreeRADIUS and dnsmasq were
healthy. Previously inactive AI and telemetry units remained inactive. Live checks
covered service states, running executable hashes, generated file permissions,
health endpoints, authorization, served UI/assets, invalid PAP rejection, current
pointer and sequence preservation. Browser login, dashboard, Release Security and
logout passed without page errors or server errors.

The API reports `admission_recorded`, `signature_verified_at_admission: true` and
`current_binary_matches_receipt: true`. It correctly keeps
`signature_reverified: false`: reading the page checks the installed record and
API binary, not fresh attestations for every request.

## Secret-reference migration

The subsequent transaction `20261202T111104Z-secret-refs-96bd6573` migrated the four
observed inline sources: three configuration fields and the stored localhost
RADIUS-client secret. Credential values were preserved in four root-owned,
single-link, mode-0600 files inside the protected secret directory. The configuration
uses file references and `allow_inline: false`.

Before maintenance, the candidate configuration passed the installed CLI's
validator, and comparison confirmed that other configuration values were unchanged.
The transaction quiesced writers, retained checked data/configuration/network
snapshots and used the existing startup interlock and rollback implementation.
Only the intended secret/ref fields changed in the database client row. Generated
`clients.conf`, `proxy.conf` and LDAP module bytes match their pre-change copies.
Provider inspection now reports **four ready references, zero inline sources,
zero missing references and zero provider errors**.

The 56 live checks and authenticated browser flows passed again. The admission
sequence and installed release remained unchanged. Core-table comparisons still
match the signed activation snapshot: local users 2, roles 4, vouchers 0, bandwidth
profiles 4, portal profiles 1 and identity sources 3; database integrity passed.
The intentional RADIUS-client field migration is recorded separately. Completed
maintenance helper units were stopped; protected journals and backups remain.

This did not rotate credentials or remove their copies from protected historical
snapshots or generated daemon files. It does not certify external secret managers,
HA replication, customer devices or production rotation. No secret values, config
snapshots, private keys or GitHub credentials were committed.

## Regression evidence

All workflows on `e67c5d1` passed:
[CI](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/46866570065),
[PostgreSQL runtime](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/46866570001),
[five protocol fuzz targets](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/46866569873),
and [release candidate security](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/46866569840).
The latter is a push run with passing vulnerability gates and candidate packaging;
its signing job is intentionally restricted to manual main runs. The real signed
artifact deployed here comes from the earlier signing run listed above.

| Validation | Result |
| --- | --- |
| Full hosted Go regression | 1,637 pass events, 5 explicit skips, 0 failures |
| Full hosted Python contracts | 200 passed, 0 skipped |
| Hosted browser suite | 37 passed |
| Full Windows Python contracts | 168 passed, 32 platform skips |
| Selected integrated contracts on Ubuntu VM | 109 passed, 0 skipped |
| Real offline predicate/negative checks | 7 passed |
| Live installed-system checks | 56 passed before and after secret migration |
| Authenticated live browser | Login/dashboard/admission/logout passed |

Go parent/subtest events are not unique feature counts. The five explicit skips
are live database conversion, live PostgreSQL migration, two live PostgreSQL RADIUS
fixtures and live IANA assignment. Separate PostgreSQL workflow fixtures do not
relabel those suite skips. Unit cryptographic process calls are mocked; the real
network-isolated verification evidence above is separate.

## Remaining gates

The final readiness API reports **4 blocked, 4 warned, 17 degraded and 69 passed**.
Its four blocked checks are outbound CoA/disconnect with a retained blocked request,
disabled multi-service accounting correlation, identity failover in monitor mode,
and machine/user EAP correlation in monitor mode. These require deliberate runtime
configuration, compatible clients and acceptance evidence. Audit history was not
deleted and authentication policy was not enabled solely to change a score.

NAS-0116 still needs authenticated production activation/recovery across every
restore entry point, full OS/snap/language/base/content/firmware/image coverage and
remediation, Store/model/confinement work, governed exceptions/SLAs/retention,
independent reviews and recovery drills. Lab snapshots are protected plaintext
integrity records. This execution does not establish encrypted production recovery,
physical power-loss acceptance or full-appliance image certification.

Other open software and acceptance work includes production PostgreSQL cutover,
PITR/HA/geo-DR, rolling mixed-version behavior, cluster consensus, telecom data
planes, authoritative packet corpora, hardware-backed security, physical Pi/vendor
labs and the 30-day soak program. Fresh full-image remediation was not run here.
Signed lab deployment does not complete these milestones.

See [machine-readable results](2026-12-02-signed-node-results.json),
[retained evidence hashes](2026-12-02-signed-node-evidence.json),
[implementation changes](2026-12-02-signed-node-changes.csv), and
[all 135 milestone assessments](2026-12-02-signed-node-milestones.csv).
Publication uses the isolated worktree and preserves the existing root-workspace
changes. Earlier dated reports remain unchanged.
