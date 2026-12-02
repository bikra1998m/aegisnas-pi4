# Ubuntu VM deployment and trusted release validation

Report date: December 2, 2026. Implementation, deployment and signing below were
executed December 1; all eight deployed services were checked active again on
December 2. **Lab deployment: PASS. Production release: BLOCKED.**
Roadmap remains **90 Complete / 22 Partial / 23 Missing**.

## Delivered changes

The existing Ubuntu VM now runs application commit
[`9298eee`](https://github.com/bikra1998m/aegisnas-pi4/commit/9298eee493fef5a030ec0850c69e6cf3f32a7e1a)
with SQLite schema 103. Existing user/configuration data was preserved. GitHub
`main` was fast-forwarded from `7004511` to the tested checkpoint, then advanced
to the release-builder correction
[`320356e`](https://github.com/bikra1998m/aegisnas-pi4/commit/320356ecdeacd2a86a349d2ed858d420f54db174).
That correction changes SBOM generation, not the deployed Go/UI functionality.

The [deployment tool](https://github.com/bikra1998m/aegisnas-pi4/commit/5e421381d4f4a32b90ff706bc1def7c39d9b055c)
checks the independently approved archive digest, source identity, complete payload
manifest, dependency evidence, architecture and UI. It rehearses migration before
maintenance, quiesces writers, creates protected snapshots, switches versioned
binaries/UI, migrates and checks health. Failures restore the previous installation;
interrupted transitions remain guarded by a systemd startup condition. Recovery
state is retained rather than deleted. See the [operator guide](../ubuntu-lab-release-deployment.md).

The first actual deployment exposed a FreeRADIUS permissions defect: a root-created
dictionary became unreadable to the daemon after its mode changed from 0644 to
0640 while its group stayed `root`. The command automatically restored schema 101,
the old binaries/configuration and nftables, and brought the services back online.
The retained failed database reached schema 103 and passed integrity checking;
the restored database and all six checked user/configuration tables matched their
snapshots. The failed attempt is not counted as a successful deployment.

The correction assigns the configuration directory's daemon-readable group while
preserving file ownership and mode 0640. Writes now use an opened directory handle;
escaping symlinks, hard links and special files are rejected. Packaged relative
module links remain intact. The second deployment succeeded, and the live daemon
read the resulting files without restoring world access.

## Live validation

| Executed scope | Result |
| --- | --- |
| Deployment contracts on Ubuntu | 22 PASS; zero skips, including failed migration/health, corrupt backups, interrupted restore, startup guard and real OS locking |
| Deployment contracts on Windows | 12 PASS / 10 explicit platform or symlink-privilege skips |
| Isolated Linux permission regressions | 12 test/subtest PASS events; zero skips; production configuration was not used as a fixture |
| Live VM checks after deployment | 50 PASS: service states, running executable hashes, restricted RADIUS file permissions, HTTP/API health, authenticated reads, UI/asset digests and a real Access-Reject |
| Real browser | Login page, authenticated Dashboard, Release Security and logout PASS; no JavaScript exceptions or server errors in those flows |
| Live migration | Schema 101 to 103 PASS; SQLite integrity checks pass |
| Core data preservation | Exact content digests and counts match for local users, roles, vouchers, bandwidth profiles, portal profiles and identity sources |
| Actual failure recovery | Failed schema-103 candidate restored to schema 101, with the same six core tables; old services recovered |
| December 2 continuity | All eight deployed service units active |

Data counts were 2 local users, 4 roles, 0 vouchers, 4 bandwidth profiles,
1 portal profile and 3 identity sources. Private row contents and their individual
table digests are not published. Normal health/authentication checks can create
audit or last-use records; the comparison does not claim the live database is
byte-immutable after startup. No account reseeding, OS package upgrade or VM reboot
was performed. Previously inactive AI/telemetry services remain inactive.

The first SSH launcher timed out waiting for a oneshot unit, but the systemd-managed
transaction continued and rolled back. The retry uses `systemd-run --no-block` and
separate journal monitoring. Completed transient maintenance units were cleaned up;
their transaction records, failed state and logs remain protected on the VM.

## Hosted regression and signing

All four development workflows passed on `320356e`:
[CI](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/46658945465),
[PostgreSQL](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/46658945503),
[protocol fuzzing](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/46658945523),
and [release evidence](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/46658945500).
The complete Go suite recorded **1,637 pass events, five explicit skips and zero
failures**; Python recorded **178 PASS** and the browser suite **37 PASS**.
Parent/subtest events are not counts of unique features. The five Go skips remain
the live conversion, live PostgreSQL migration, two live PostgreSQL RADIUS fixtures
and live IANA assignment; separate fixture runs do not relabel those skips.

The first eligible [trusted run](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/46655991905)
created provenance but failed at SBOM attestation. The combined CycloneDX document
lacked `serialNumber`, required by the
[pinned official action's parser](https://github.com/actions/attest-sbom/blob/55e972012fb8695c1b0049174547f1fcb4baa8a5/src/sbom.ts).
A regression fixture reproduced that failure. The builder now emits a new UUID
URN while preserving both component inventories and dependency graphs; duplicate
references still fail. Verification policy was not relaxed.

The subsequent [manual main run](https://github.com/bikra1998m/aegisnas-pi4/actions/runs/46659341284)
**passed end to end**. Both AMD64 and ARM64 archives received real provenance and
SBOM attestations, passed GitHub CLI verification for the expected repository,
workflow, `main` ref and exact source digest, were admitted under protected policies,
and passed staged-payload reverification. Both one-byte-altered archives were
rejected because their changed digests had no matching attestations.

The downloaded receipt archive matches GitHub's SHA-256. Both receipts record
`signature_verified_at_admission: true`; both subsequent reports record
`signature_reverified: true`. Source is `320356e`, release sequence 14. Sequence
stores used by this execution belong to the ephemeral runners, not the VM.

This is not a production release or signed full-appliance image. The VM was
deployed through the explicit lab path using the tested `9298eee` artifact; its
Release Security page accurately reports `not_admitted`. CI signing of later
archives does not retroactively authenticate that installation. Node admission
and authenticated production activation/recovery remain separate work.

## Remaining work and evidence

NAS-0116 now has executed trusted signing, verification, admission, reverification
and tamper evidence. It remains Partial because complete OS/snap/firmware/image
coverage and remediation, production activation and every restore entry point,
approved governance and independent review remain unfinished. The lab snapshots
are protected plaintext with integrity records, not encrypted production recovery.
The interruption tests do not certify physical power loss or external side-effect
rollback.

The deployed readiness API still reports 5 blockers, 4 warnings, 17 degraded and
68 passing checks. PostgreSQL production cutover/HA/soak, telecom enforcement,
cluster consensus, hardware-backed security, authoritative packet corpora, physical
vendor/Pi labs and the 30-day acceptance program remain open. More software work
is required as well as external infrastructure. No incomplete milestone was marked
Complete. The daily fuzz workflow is configured on `main`; no scheduled run was
recorded by the December 2 query, so scheduled execution history is not claimed.

See [results](2026-12-02-vm-deployment-results.json),
[evidence hashes](2026-12-02-vm-deployment-evidence.json),
[source changes](2026-12-02-vm-deployment-changes.csv), and
[all milestone assessments](2026-12-02-vm-deployment-milestones.csv).
Earlier reports remain unchanged. Local root-workspace changes were preserved;
GitHub publication used the isolated worktree. Snapshots, keys, credentials and
test binaries were not committed.
