# NAS-0116 implementation and release checklist

Engineering status: **Partial**. This checklist includes remaining software work
as well as external evidence; none of the unchecked items is completed by plan.

- [x] Add Go/npm dependency inventories and local evidence capture.
- [x] Implement fail-closed scan-result and evidence-integrity checks.
- [x] Add negative tests for failed, missing, malformed, stale and tampered evidence.
  October 29 follow-up rejects non-integer dependency, npm and OS report schema
  versions, with failing reproductions retained separately from successful reruns.
- [x] Add candidate build, provenance/SBOM attestation and verification workflow.
- [x] Route both expected signed CI candidates through policy-bound admission before uploading them; retain receipts. Real workflow execution is recorded below.
- [x] Add non-waiving comparison of scanner findings with shipped command imports for both Linux targets.
- [x] Execute a passing end-to-end trusted workflow on an actual candidate.
  December 1 manual main run on `320356ecdeacd2a86a349d2ed858d420f54db174`
  signed and verified both platform archives, admitted them under runner-owned
  policies and reverified the staged payloads. This is binary-candidate evidence,
  not full-image certification or VM production activation. See the
  [executed report](reports/2026-12-02-vm-deployment-readiness.md).
- [x] Remediate all blocking dependency findings or approve a governed policy change.
  December 1: upgrade to upstream crewjam/saml 0.5.2 and its XML/JWT dependencies.
  Signed callback regression tests exercise the actual signature, request tracker,
  identity mapping and session path; an assertion with no usable identity is
  rejected. The [updated Go advisory](https://pkg.go.dev/vuln/GO-2026-6909)
  identifies 0.5.2 as fixed. React Router 7.18.5 also remediates the two advisory
  findings exposed by the first December 1 hosted run. The complete clean-source
  gate passed on `da5940f50fc7262c3d3c2af76648ff4b36ed01ae`: zero Go findings on
  Linux AMD64/ARM64 and zero npm findings, without a policy waiver. See the
  [current evidence](reports/2026-12-01-roadmap-readiness.md). This dependency
  checkbox does not close OS/image, trusted signing or activation acceptance.
  November 23: Go 1.26.11 removes GO-2026-6859, but GO-2026-6909 in crewjam/saml
  remains blocked on both Linux architectures and has an admin SAML call path.
  At that checkpoint no known fixed version or policy waiver was available. See
  the [historical security assessment](reports/2026-11-23-snap-security-github-final.md).
  Historical November 5: Go AMD64/ARM64 package scans were clear after the official crypto
  module split, and npm audit was clear after the follow-redirects patch. The
  committed-source dependency gate passed on `0578d45158454b707d0f41ab669741c47343ad84` without a policy waiver.
- [x] Verify a real signed candidate and reject a tampered copy.
  Both original archives passed provenance/SBOM verification; both one-byte
  tampered copies were rejected in the same trusted workflow. The original SBOM
  format failure remains recorded separately from the corrected run.
- [x] Add verified candidate staging with signature admission, payload integrity and downgrade tests.
- [x] Add full staged-payload re-verification against the original signed archive, current policy and existing sequence reservation; fix group-writable publication permissions and reject later unsafe changes. See [re-verification](release-reverification.md). Local unit signature checks use mocks; the December 1 trusted hosted run additionally executed real verification for both archives.
- [x] Persist verified sequence/artifact reservations before staging publication; reject downgrade and sequence reuse across invocations, serialize admissions, and test process-exit/I/O-failure recovery on Windows and Ubuntu. Windows does not certify Linux directory durability or permissions.
- [x] Add explicitly approved offline trust material and execute real node admission
  and reverification without network access or GitHub credentials. Require both
  predicates, numeric repository/owner identities, pinned verifier/material hashes
  and fresh evidence. Wrong repository, ref, source, workflow and altered artifacts
  were rejected on the Ubuntu VM.
- [x] Integrate signed admission and pre/post-migration reverification into the lab
  deployment transaction. The December 2 activation of `320356e` passed 56 live
  checks, preserved the six checked core tables and sequence floor, and displayed
  an admission record matching the API binary. See the [signed-node report](reports/2026-12-02-signed-node-readiness.md).
- [x] Implement a separate encrypted SQLite recovery snapshot and authenticated staging path, with strict archive bounds and no unsigned fallback. See [scope and limitations](authenticated-recovery-staging.md).
- [x] Add a distinct authenticated PostgreSQL logical-backup format, real
  exported-snapshot collection and private staging with actual restore fixtures.
  See [PostgreSQL scope](postgresql-encrypted-backups.md). Production activation,
  global roles/configuration, managed backup and retention remain open.
- [x] Add explicit authenticated same-schema offline SQLite/config restore with
  approved digest/key/context, path/schema/integrity/reference checks, retained
  safety copies and ordinary replacement-failure compensation. Disable unsafe
  raw ZIP live API/CLI and helper activation; retain inspection. Windows/Ubuntu
  CLI fixtures, hosted regressions and signed deployment passed. See the
  [December 7 report](reports/2026-12-07-authenticated-restore-readiness.md).
- [ ] Integrate admission and authenticated recovery with production activation and every database/config restore entry point; validate coordinated rollback and power-loss behavior.
  December 1 adds a separate digest-approved lab deployment transaction with
  actual Ubuntu upgrade and rollback evidence. The live permission failure was
  recovered, the writer was corrected, and the second deployment passed. This
  lab path does not create a signed admission receipt or authorize production.
  December 2 adds the separately tested signed lab mode described above. It uses
  genuine admission and preserves independent sequence state across rollback;
  its snapshots still lack authenticated production-recovery orchestration and
  physical power-loss acceptance. The broad production item remains open.
  November 5 legacy CLI repairs add WAL-consistent SQLite backups, strict bounded
  archive/manifest validation, PostgreSQL rejection, offline sidecar guards and
  staged replacement with ordinary I/O-failure compensation. Actual Windows and
  Ubuntu fixture results are recorded in the [recovery report](reports/2026-11-05-recovery-cli-readiness.md).
  Checksums still do not authenticate these archives; this acceptance item stays open.
- [x] Add pinned OS/rootfs and OCI-archive inventories and vulnerability gate commands.
- [x] Add bounded read-only inventories of snap blobs, firmware and boot files, with independent-digest comparison and fail-closed coverage status. See [artifact inventory](appliance-artifact-inventory.md).
- [x] Add mount/blob-bound nested package evidence collectors, including native
  snap manifests, pinned tools, database freshness, retained failures and tests
  for missing distro/source attribution. See [mounted snap evidence](mounted-snap-security.md).
  This bounded collection capability does not clear every snap or certify a full image.
- [ ] Complete nested snap package inventories/scans, firmware advisory mapping and artifact-to-image binding, then execute signed full-image workflows. File hashes alone do not close this gate.
  Native snap Debian records still need binary-to-source package attribution;
  language libraries, unmounted/unsupported revisions, referenced base/content
  artifacts and publisher assertions also remain open. Zero matches with missing
  package/distro metadata cannot pass. Current and recovered execution epochs
  are separated in the [November 23 report](reports/2026-11-23-snap-security-readiness.md).
- [ ] Implement approved exception lifecycle, remediation SLA and audit retention.
- [x] Expose accurate installed-admission state in admin API/UI and support bundles with authorization tests.
- [x] Add reproducible isolated real API/SQLite/support-bundle tests and HTTP latency measurement.
- [ ] Complete builder/security review, release permission review and recovery drills.

See [supply-chain-release-security.md](supply-chain-release-security.md).
Current recovery and signed-node activation evidence: [December 7 report](reports/2026-12-07-authenticated-restore-readiness.md).
Earlier signed-node activation evidence: [December 2 report](reports/2026-12-02-signed-node-readiness.md).
Earlier deployment and trusted signing evidence: [original December 2 report](reports/2026-12-02-vm-deployment-readiness.md).
Historical OS/image blockers: [November 23 validation](reports/2026-11-23-snap-security-github-final.md).
