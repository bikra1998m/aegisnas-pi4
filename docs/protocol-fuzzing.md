# Protocol fuzzing and failure triage

NAS-0122 is **Partial**. Five native Go fuzz targets now cover bounded protocol
inputs and run their seed corpus in the normal Go test suite. They do not certify
every registry attribute, vendor firmware, telecom data plane or transport.

| Target | Assertions |
| --- | --- |
| `FuzzVendorAttributeDecode` | Truncated and malformed VSA headers/lengths, tag bounds, grouped expansion bounds, immutable and independently owned wire evidence |
| `FuzzVendorAttributeRoundTrip` | All nine supported type/length formats; value, vendor/type, tag, order and repeated-value preservation; oversized/tag rejection |
| `FuzzGroupedVendorDepth` | Repeated nested type numbers preserve full OID ancestry; over-depth groups produce diagnostics |
| `FuzzRadiusPacketValidation` | Arbitrary packets cannot panic or change input; accepted packets satisfy independent packet/attribute length and count checks |
| `FuzzCiscoAVPair` | Malformed sequence/name/value/control inputs are rejected; accepted values have stable normalization and nonempty names |

Seeds are synthetic software regression vectors. NAS-0121's authoritative,
per-attribute wire-vector collection remains a separate, unfinished task.
Mutation campaigns found after this document must retain the original failure;
passing a later retry does not erase it.

## Run and reproduce

Use the Go version pinned in `go.mod`. Run the seed corpus:

```sh
go test ./internal/radius -run '^Fuzz' -count=1
```

Run one bounded campaign, substituting another target from the table as needed:

```sh
go test ./internal/radius -run '^$' -fuzz '^FuzzVendorAttributeDecode$' \
  -fuzztime=30s -parallel=2 -timeout=15m
```

Go stores minimized failing inputs under `internal/radius/testdata/fuzz/TARGET/`.
Keep those inputs in source control after checking that they contain only
synthetic data, and replay the exact printed `go test -run=...` command. Never
replace a failed corpus entry with an empty seed or hide it behind a skip.

The `Protocol fuzzing` workflow runs a separate 30-second job per target on pushes
and pull requests. Its daily schedule uses five-minute campaigns and becomes
active only after the workflow reaches the default branch. It has read-only
repository permissions and retains JSON logs and minimized failures for 30 days,
including when a job fails. It does not send packets to an appliance. The ordinary
full-suite CI also replays committed seeds.

## Triage and remaining acceptance

A failing campaign blocks its CI check. Before accepting a repair, reproduce the
failure on the recorded Go version/commit, minimize it, determine the affected
input boundary, add the regression input, repair the parser, replay the corpus,
and rerun the affected mutation target and package regression suite. Keep command,
platform, commit, exit status and execution count with the original failure.
Potential security findings require private maintainer triage before publishing
inputs that contain sensitive data or disclosure details.

The December 1 seed review reproduced two implementation defects: nested VSAs
with repeated type numbers selected an ancestor's schema entry, and AVPairs with
an empty name after namespace/sequence parsing were accepted. Both have retained
regression seeds and parser repairs.

Remaining NAS-0122 acceptance includes a reviewed attribute/direction/grammar
coverage map, comprehensive extended/telecom/transport corpora, sustained campaign
history on supported architectures, memory/race/resource testing, external review,
and an assigned triage owner with approved response deadlines. The documented
30-day artifact retention is a workflow setting, not a claim that a staffed
security-response SLA or sustained campaign history has been established.
