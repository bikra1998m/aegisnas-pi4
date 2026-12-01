# Roadmap continuation - December 1, 2026

**Roadmap: 90 Complete / 22 Partial / 23 Missing. Production release: BLOCKED.**

This continues the November 23 checkpoint on
`codex/roadmap-checkpoint-20261105`, based on commit
`011b6712ae4a7ea0825b5338408864c258362f12`. Existing historical reports and the
deployed appliance are preserved. No milestone is marked Complete by this work.

## Implementation

- Upgrade `crewjam/saml` from 0.5.1 to 0.5.2, with its upstream XML and JWT
  dependencies. The [Go advisory](https://pkg.go.dev/vuln/GO-2026-6909) now identifies
  the fixed version; its November 23 "no known fix" assessment is historical.
- Reject SAML callbacks that have no usable identity instead of creating the
  shared `saml-admin` identity. Locally generated, signed assertions exercise the
  real callback, signature verification, request cookies, claim mapping and
  database session creation. Tests include valid NameID/attribute identities,
  foreign namespaces, missing validation fields, expiry, incorrect audience and
  recipient/request, unsigned and tampered assertions, and absent tracking.
- Add five Go fuzz targets and push/PR/manual/daily workflow configuration with
  bounded runs and retained failures. Daily scheduling requires the default
  branch. Ordinary tests replay the seeds.
- Fix two reproduced parser defects: nested VSA types must match their immediate
  child schema, preserving the full OID; parsed Cisco AVPairs must have a nonempty
  name after removing namespace and sequence syntax.

NAS-0122 advances from Missing to Partial. The
[fuzzing guide](../protocol-fuzzing.md) states remaining coverage, sustained-run,
architecture and triage requirements. These synthetic inputs do not complete
NAS-0121's authoritative per-attribute vectors or vendor certification.

## Verification

At source publication, the focused Windows SAML/SSO tests passed. The initial
protocol seed extension reproduced five failing cases (two nested-group cases,
three empty-name cases); the failures are retained separately from repaired runs.
Full Go, mutation fuzzing, current vulnerability gates and hosted workflow
results are pending final reconciliation. Interrupted local commands have partial
logs and no successful completion receipt; they are not counted as passes.

Raw local outputs are retained in `.tmp/roadmap-20261201/` and are not committed.
Hosted results and source commit identity will be recorded after execution.

## Remaining roadmap

NAS-0116 still requires a passing clean-source security gate, actual trusted
signing/tamper/admission execution, complete image/snap/firmware coverage and
remediation, coordinated authenticated activation/rollback, and governance review.
NAS-0008 still requires production cutover/recovery, service/device integration,
HA/outage/soak and operational acceptance. Telecom runtime integration, cluster
consensus/fencing, observability, hardware-backed security and the remaining
software packages are still unfinished.

Physical vendor/Pi labs, independent security review, real Store/IANA identities
and sustained acceptance (including the 30-day soak) require evidence beyond
local unit tests and GitHub CI. Access to the Windows development machine alone
does not supply those prerequisites. The complete contracts remain in the
[master roadmap](../enterprise-nas-master-implementation-roadmap.md) and
[engineering backlog](../enterprise-nas-engineering-backlog.csv).
