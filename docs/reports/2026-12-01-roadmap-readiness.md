# Roadmap continuation - December 1, 2026

**Development validation: PASS. Production release: BLOCKED.**
**Roadmap: 90 Complete / 22 Partial / 23 Missing.** No milestone is newly Complete.

Tested source: [`da5940f`](https://github.com/bikra1998m/aegisnas-pi4/commit/da5940f50fc7262c3d3c2af76648ff4b36ed01ae),
following implementation commit
[`49e8a95`](https://github.com/bikra1998m/aegisnas-pi4/commit/49e8a95e53ca77f3787041e4137642b6094ee58b),
on `codex/roadmap-checkpoint-20261105`. Both commits are pushed. The later
documentation-only follow-up does not redefine the tested source or assert a
release signature.

All four final hosted workflows passed:
[CI](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/46637767231),
[PostgreSQL](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/46637767158),
[protocol fuzzing](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/46637767085),
and [release candidate security](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/46637767166).
The signing job was SKIPPED under the existing main/manual-dispatch policy.
The resulting Linux AMD64/ARM64 archives are unsigned development candidates.

## Implemented behavior

- Upgrade `crewjam/saml` 0.5.1 to 0.5.2 and its XML/JWT dependencies. The
  [updated Go advisory](https://pkg.go.dev/vuln/GO-2026-6909) identifies the fixed
  version. Reject identity-less SAML callbacks instead of using a shared
  `saml-admin` principal.
- Add 25 signed SAML scenarios through the real callback, signature verification,
  request cookies, claim mapping and session persistence. Valid NameID and
  attribute identities succeed. Foreign namespaces, missing identity/validation
  fields, expiry, incorrect audience/recipient/request, unsigned/tampered responses
  and absent request tracking fail without creating a session or panicking.
- Update React Router and React Router DOM to 7.18.5 after the first hosted gate
  exposed [route-discovery denial of service](https://github.com/remix-run/react-router/security/advisories/GHSA-2rq8-3rm6-2w8f)
  and [deserialization prototype pollution](https://github.com/remix-run/react-router/security/advisories/GHSA-qhgm-jj2j-75wj)
  findings. npm also resolves `set-cookie-parser` 2.7.3. These are inventory
  findings, not a claim that an exploit occurred in this client-side application.
- Add five native Go fuzz targets and 51 synthetic seeds for VSA lengths, tags,
  repetition, nesting, packet validation and Cisco AVPairs. Push/PR/manual jobs
  execute bounded campaigns and retain failures. Daily scheduling takes effect
  only after the workflow reaches the default branch.
- Repair two reproduced parser defects: repeated nested VSA type numbers must
  match their immediate child schema and preserve the full OID; AVPair names
  cannot become empty after removing namespace/sequence syntax.

NAS-0122 advances from Missing to **Partial**. Its
[coverage and triage guide](../protocol-fuzzing.md) records the unfinished work.
The code/dependency commits change 18 paths; see the
[source change ledger](2026-12-01-roadmap-changes.csv).

## Executed validation

| Scope | Result |
| --- | --- |
| Final hosted full Go suite | PASS: 1,627 test/subtest/seed pass events; 5 explicit skips; zero failures |
| Hosted Python contracts | PASS: 154 tests, zero skips |
| Final frontend build and browser suite | PASS: 37 browser tests, zero failures/skips/flaky results; local TypeScript/Vite build also passes |
| Windows signed SAML/SSO tests | PASS; actual generated signatures and isolated local database |
| Windows protocol seeds | PASS: 51 seeds across five targets, including all five initially failing cases |
| Final hosted Linux mutation campaigns | PASS: five targets, 852,963 executions total |
| Windows mutation campaigns | PASS: five targets, 964,049 executions total |
| Isolated Ubuntu lab VM candidate tests | PASS: 26 SAML and 56 protocol test/subtest events; zero failures/skips |
| PostgreSQL 14 / 18 runtime and migration suites | PASS: 181 events on each version, zero failures/skips |
| Actual conversion / encrypted backup CLI on each PostgreSQL version | PASS: 16 / 36 checks per version |
| Real FreeRADIUS/PostgreSQL packets | PASS: 117 checks on a disposable Ubuntu runner |
| Authenticated SQLite / legacy recovery CLI | PASS: 24 / 37 checks |
| Clean committed-source dependency security | PASS: zero Go findings on Linux AMD64/ARM64 and zero npm findings; 65 Go and 184 npm components inventoried |
| Linux AMD64/ARM64 candidate archives | PASS hosted build/upload; physical Pi execution and independent local candidate-archive verification NOT TESTED |
| Existing deployed lab services and HTTP health | PASS: 15 checks; all eight service identities unchanged |
| Trusted signing, production admission/activation, full image and hardware/soak certification | Not completed; production release remains BLOCKED |

Go pass counts include parents and subtests/seeds; they are not counts of unique
features. Separate fixture and Make-target results are not added again to that
total. Full-suite skips remain explicit: SQLite-to-PostgreSQL live conversion,
live PostgreSQL migrations, the two live PostgreSQL RADIUS fixture tests, and
live IANA assignment. Separate fixture success does not retroactively change
those skips. PostgreSQL 14 results are legacy compatibility evidence, not a
supported-production recommendation.

The VM executed newly built test binaries in a fresh private directory, using
temporary databases and loopback test servers. All 929 relevant source/config/
module files matched the published source before compilation, and uploaded
binaries matched local SHA-256 hashes. The installed deployment remains
`7004511cfbea5f30d53db9b6ac768e059d7cfaf1`. No installed binary/config replacement,
production database restore/migration, service restart, OS upgrade or reboot
occurred. The VM check does not certify an external IdP, physical NAS or Pi.

Each mutation campaign had a 30-second budget and two workers; execution counts
vary with generated inputs and are not throughput certification. The two isolated
VM test commands took 1.852s and 0.967s. Its seven local HTTP checks observed
0.001152-0.013016s. The local frontend build took 16.435s including
TypeScript. These measurements are fixture timings, not production latency,
capacity, SLO, RPO/RTO or sustained-soak results.

## Preserved failures and evidence

The initial parser seed extension failed on two nested-OID cases and three empty
AVPair-name cases before the repairs. Those original failures are retained.
The first [security workflow](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/46636363775)
failed on React Router dependency findings; the later dependency update and
passing clean-source run are distinct records. Its Go scans were already clear.
Local aggregate Go, initial fuzz compilation and initial security commands were
interrupted by the chat/access transition before completion receipts; their
partial logs are not counted as passes. Windows mutation retries completed.

Decoded hosted logs, local outputs and failed attempts remain under
`.tmp/roadmap-20261201/`. The final downloaded security evidence ZIP matches the
GitHub artifact digest, and every scanner stdout/stderr digest matches its
manifest. This verifies evidence integrity, not a production attestation.
Earlier dated reports remain unchanged. Root `main` and unrelated working
changes are preserved; publication uses the existing isolated development
worktree. No credentials, fixture databases or test binaries are committed.

See [machine-readable results](2026-12-01-roadmap-results.json),
[retained-evidence hashes](2026-12-01-roadmap-evidence.json), and
[all 135 milestone assessments](2026-12-01-roadmap-milestones.csv).

## Remaining roadmap

NAS-0116 remains the first unfinished milestone: actual trusted signing/admission
and tamper execution, complete OS/snap/language/firmware/image coverage and
remediation, Store/model/RADIUS confinement, coordinated authenticated activation
and every restore path, power-loss recovery and governance review remain open.
The earlier OS/snap findings were not remediated or rescanned by this dependency
work; they are not relabeled as current clean-image evidence.

NAS-0008 still needs production cutover/recovery, service/device integration,
HA/outage/soak and operational acceptance. Telecom runtime integration, cluster
consensus/fencing, observability, hardware-backed security, full packet corpora
and other software packages remain unfinished. Completing all roadmaps requires
more software work as well as physical Pi/vendor and multi-node labs, independent
security review, real identities and sustained evidence including the 30-day
soak. Local development-machine access and passing CI do not supply those gates.
The [master roadmap](../enterprise-nas-master-implementation-roadmap.md) and
[backlog](../enterprise-nas-engineering-backlog.csv) retain the complete contracts.
