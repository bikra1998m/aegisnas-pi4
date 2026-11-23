# PostgreSQL backup implementation and reconciliation - 2026-11-23

Continued from `fabe6cefc4060ec89742a3fe609035d0152f74c8`. The entry inventory recorded 1,470
files, 190 earlier reports and 525 root status entries, with no staged files.
The publication worktree matched the root content and remote branch. Historical
archive findings are preserved in [the reconciliation](2026-10-15-history-reconciliation.md).
No old instructions were reapplied over subsequent improvements.

Implementation: real native pg_dump orchestration, shared exported read-only
snapshot, table/large-object/sequence inventory, explicit connection and TLS
policy, private passfile and child environment, tool identity/permission checks,
deadlines/output bounds, distinct AES-GCM domain, strict canonical manifest,
independent digest/context verification and private staging. Plaintext workspace
cleanup errors cannot produce a successful return. Existing SQLite cipher bytes
and legacy behavior are preserved and tested. There is no restore/activate option.

The real fixture creates new databases and a restricted role, covers schema 103
plus an extra ordinary schema, coordinates a concurrent commit, restores with
fail-on-error/one transaction, and compares all table contents, large objects and
sequences. Negative cases cover authentic-but-wrong selection, key/context/digest,
tampering, collision, unsupported partition coverage, row-security visibility,
wrong CA/hostname and wrong tools. The workflow uses each disposable PostgreSQL
service container's matching tools and publishes only top-level test evidence.

Preserved unsuccessful attempts:

- The first CLI compilation failed because the typed archive-size constant needed
  an explicit int64 conversion. The original build failures and successful corrected
  contracts are retained; no passing result was invented for those attempts.
- The original Windows fixture launched one psql process per table. Its retained
  run took 820.768s before a harness assertion failure. Queries were batched without
  changing the full-content comparison or converting values through Python floats.
- Both initial Windows fixtures reached successful real backup/restore but failed
  a negative-test assertion because the supposed new staging destination reused
  the already-created wrong-key filename. Distinct staging paths fixed the fixture;
  the product correctly rejected the wrong key. Both failed results remain.
- Initial Ubuntu backup collection correctly refused an old extracted tool cache
  with a mode-0775 ancestor. Its 3 PASS / 1 FAIL fixture result is retained. A new,
  hashed private copy of that tool tree was protected for the retry. The original
  cache and deployed permissions were not changed and the trust check was not waived.

Final successful fixtures use new output directories. Old database/log evidence
remains private under `.tmp/pg-recovery-20261123/`; failed attempts are not overwritten.
PostgreSQL 14.24 is legacy compatibility evidence after upstream support ended.
The earlier PostgreSQL 18.6 local tool bundle is also distinguished from fresh
hosted image versions. Functional validation does not certify package security.

Remaining software and operational work includes scheduling/retention, global and
appliance configuration/key recovery, supported release-artifact conversion,
coordinated authenticated activation/rollback, managed/PITR integration and broad
service/HA/outage/soak acceptance. The SAML and full-image/signing/security blockers
remain. The new systemd provider and backup sub-items are checked with executed
evidence; overall NAS-0008/NAS-0116 stay Partial. No telecom status is promoted.
