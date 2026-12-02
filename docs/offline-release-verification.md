# Offline release verification and signed lab activation

The admission and reverification tools can use explicitly approved offline
material. The default online verifier remains unchanged. Offline mode requires
both provenance and SBOM verification and has no fallback to online or unsigned
acceptance. The archive still passes the ordinary identity, checksum, dependency
freshness and persistent sequence checks.

## Collect public material

Use `scripts/export_release_trust.py` on a connected administrative machine.
It checks the current public GitHub repository and owner IDs, downloads the
attestation response, and obtains fresh Sigstore/GitHub roots with a pinned GitHub
CLI. It removes GitHub credential environment variables and uses an empty CLI
configuration. This collector currently supports public GitHub repositories.

```sh
python3 scripts/export_release_trust.py \
  --repository bikra1998m/aegisnas-pi4 \
  --repository-id 1214569288 --owner-id 124655421 \
  --artifact-sha256 APPROVED_ARCHIVE_DIGEST \
  --commit APPROVED_SOURCE_COMMIT \
  --verifier /protected/tools/gh \
  --verifier-sha256 APPROVED_GH_BINARY_DIGEST \
  --output /protected/verification-material/new-collection
```

The artifact digest and source approval come from the trusted release record,
not from the archive. Verify the CLI distribution through its official release
digest before approving its executable hash. The output directory must be new.
`verification-material.json` says `collected` and `signature_verified: false`:
collection alone does not authenticate a release or authorize installation.

HTTP JSON is decoded explicitly as UTF-8. The exporter preserves Unicode values
and writes ASCII-escaped JSON lines. This matters for signed transparency-log
checkpoints: decoding UTF-8 with a Windows legacy code page corrupts their em-dash
signature marker. Such corrupted material is rejected; it is not repaired or
accepted by weakening the signature checks.

Transfer the public bundle, roots and collection record through the administrative
channel, verify their hashes, and install them under a protected directory outside
application backup/rollback paths. GitHub credentials are not needed on the target.
See [GitHub's offline verification procedure](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline).

## Approve a protected policy

Keep the policy and material root-owned on the VM. Use non-symlink, single-link
regular files and parents that other accounts cannot write. For signed lab
activation, use paths such as `/etc/aegisnas-release-trust/` and
`/var/lib/aegisnas-release-sequence`, outside `/etc/aegisnas`, `/var/lib/aegisnas`,
the payload links, release directories and deployment transactions.

Example policy structure; every all-zero hash must be replaced with an independently
approved value. The verifier hash is for the target machine's CLI executable,
which may differ from the collection machine's executable.

```json
{
  "schema_version": 1,
  "repository": "bikra1998m/aegisnas-pi4",
  "repository_id": 1214569288,
  "owner_id": 124655421,
  "platform": "linux-amd64",
  "minimum_sequence": 14,
  "allowed_commits": ["0000000000000000000000000000000000000000"],
  "offline_verification": {
    "schema_version": 1,
    "retrieved_at": "2026-12-02T00:00:00+00:00",
    "source_commit": "0000000000000000000000000000000000000000",
    "artifact_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
    "bundle": {
      "path": "/etc/aegisnas-release-trust/bundle.jsonl",
      "sha256": "0000000000000000000000000000000000000000000000000000000000000000"
    },
    "trusted_root": {
      "path": "/etc/aegisnas-release-trust/trusted-root.jsonl",
      "sha256": "0000000000000000000000000000000000000000000000000000000000000000"
    },
    "verifier": {
      "path": "/opt/aegisnas/deploy-tools/gh/gh",
      "sha256": "0000000000000000000000000000000000000000000000000000000000000000"
    }
  }
}
```

The policy permits material up to 24 hours old and at most five minutes in the
future. Refresh and independently approve material before later admissions.
Offline roots cannot reveal a revocation that happened after collection. A policy
change does not rewrite an old receipt; make a new admission if the current policy
no longer matches it, keeping the same persistent sequence store. Expired candidate
dependency evidence still blocks, even with fresh trust roots.

Verification freezes bounded private copies of the approved verifier, bundle,
roots and archive. It checks both predicates using the expected workflow, `main`
ref, source digest and GitHub-hosted builder. It then checks the numeric repository
and owner IDs, certificate identity and artifact digest in the verifier's successful
JSON result. This adds ID binding to the CLI's offline name checks. Missing fields,
changed files, wrong hashes, stale material and failed verification are blocking.

## Activate an admitted candidate in the lab

Provision the persistent state once using the normal [admission procedure](release-admission-runbook.md).
Never initialize a fresh state directory merely to bypass an existing floor.
The signed mode of the [lab deployment command](ubuntu-lab-release-deployment.md)
uses the policy and state directly:

```sh
sudo python3 scripts/deploy_lab_release.py \
  --artifact /protected/download/aegisnas-linux-amd64.tar.gz \
  --expected-sha256 APPROVED_ARCHIVE_DIGEST \
  --commit APPROVED_SOURCE_COMMIT \
  --admission-policy /etc/aegisnas-release-trust/policy.json \
  --admission-state /var/lib/aegisnas-release-sequence \
  --confirm 'DEPLOY LAB CANDIDATE'
```

Admission checks the independently approved digest before reserving a sequence.
The deployment re-verifies the admitted payload before maintenance and again
after migration, before starting services. Only this signed mode installs the
`/opt/aegisnas/current` pointer to the admitted release. Failed activation restores
the previous pointer and payload while preserving the separate admission floor.
Existing payload/current links must use the supported absolute versioned layout;
unsupported relative layouts are rejected before service interruption.

The Release Security page can then report an admission record matching the running
API binary. That is not fresh verification on every page read or whole-system
certification. Lab snapshots remain protected plaintext integrity records; this
does not complete authenticated production recovery, full-image security, HA,
independent review or physical power-loss acceptance. Production authorization
remains false in the lab deployment receipt.
