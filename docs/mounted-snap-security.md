# Mounted snap OS package evidence

Some snaps remove `/var/lib/dpkg/status`. Trivy can recognize the OS in these
snaps while detecting zero packages. This is a coverage failure, not a clean
security scan. The separate `scripts/scan_snap_catalog.py` path uses Syft's native
snap cataloger for shipped package manifests such as `usr/share/snappy/dpkg.yaml`
and `snap/manifest.yaml`, then scans that inventory with Grype. It does not invent
a package-manager database or treat build dependencies as installed packages.

The manifest path pins Syft **1.57.2** (JSON schema 16.1.13) and Grype **0.122.1**
(valid database schema 6). Provision the binaries from their official releases
and verify the release checksums before use. The collector records tool hashes
and rejects changes during collection. Download checksums are not a substitute
for publisher assertions, independent builder review or release attestation.

```bash
# Update a dedicated cache separately, then freeze it for collection.
GRYPE_DB_CACHE_DIR=/protected/grype-cache grype db update

sudo nice -n 19 ionice -c 3 python3 scripts/scan_snap_catalog.py \
  --root /snap/core22/REVISION \
  --artifact /var/lib/snapd/snaps/core22_REVISION.snap \
  --expected-sha256 "$INDEPENDENT_SNAP_SHA256" \
  --cache-dir /protected/grype-cache \
  --output /protected/evidence/core22-REVISION-manifests
```

The catalog selection is the `snap` tag; every accepted package must be a
versioned record from `snap-cataloger`. The Syft inventory must identify the
exact revision directory, and every vulnerability match must refer to the same
package ID, name, version and type. Non-Debian package types require separate
coverage and cannot clear this gate. Duplicate/unversioned records, unknown tools
or schemas, ignored matches and missing distro identity block the applicable
gate. Implemented OS mappings cover Ubuntu 22.04/24.04 and Ubuntu Core 22/24
base manifests. Core mapping requires both the inventory's Core identity and
package provenance from the base's shipped `dpkg.yaml`; the selected Ubuntu
release is passed explicitly to Grype and checked in its result. Other releases
need support validation. The host's OS and a build-host version are never
substituted for missing runtime distro metadata. Grype's database must be valid,
less than 24 hours old and unchanged across collection. HIGH, CRITICAL and
UNKNOWN severities block even when no fix exists. Lower severities remain in
the raw report. Source-package attribution and custom vendor packages still
require review; version matching does not establish runtime reachability. Native
snap Debian manifests omit the binary-to-source attribution needed for complete
Ubuntu advisory matching. The collector explicitly blocks clearance for those
records even if the scanner returns zero matches; detected findings remain
useful evidence. A clean native tool exit does not waive this coverage gap.

This manifest path covers declared shipped snap packages. It does not enumerate
every language library, unpackaged binary or content/base snap dependency. These
are explicit remaining coverage requirements, and `release_gate` remains BLOCKED.

NAS-0116 remains **Partial**. `scripts/scan_snap_release.py` connects a nested OS
package scan to one existing, read-only snap revision mount and an independently
recorded SHA-256 of its backing `.snap` file. It does not install, mount, refresh
or execute the snap. The output always retains an overall **BLOCKED** release gate.

The collector validates Linux mountinfo and the loop device's sysfs state. The
mount must cover the whole squashfs filesystem, have read-only mount and device
flags, have no nested mounts obscuring its contents, and map the supplied blob
without an offset or size restriction. Before and after scanning, the collector
checks the mount identity and hashes the blob. A revision change, writable mount,
missing device mapping or different blob blocks the result. An expected digest
must come from a separately retained inventory or approved artifact record; a
digest obtained from the same untrusted upload is not authentication.

Use the existing explicit revision path, not a moving `current` alias. Collect
with a new evidence directory outside the snap. Snap blobs often require root
read access; use trusted, reviewed local scripts and scanner binaries when
running with elevated privileges. The scanner reads the live kernel's account
of the mount. This is not a defense against a privileged host writer or evidence
that the snap is included in an approved immutable appliance image.

```bash
# Provision the pinned Trivy 0.76.0 and populate a dedicated database cache.
trivy --cache-dir /protected/trivy-cache image --download-db-only

sudo nice -n 19 ionice -c 3 python3 scripts/scan_snap_release.py \
  --root /snap/core22/REVISION \
  --artifact /var/lib/snapd/snaps/core22_REVISION.snap \
  --expected-sha256 "$INDEPENDENT_SNAP_SHA256" \
  --cache-dir /protected/trivy-cache \
  --output /protected/evidence/core22-REVISION
```

Trivy is pinned to the repository's OS-scanner version. The database must have
schema version 2 and a timezone-aware update time no more than 24 hours old or
five minutes in the future. Its files and version are recorded and checked for
change across the scan. Updating the database is a separate operation; the scan
does not silently update it midway. A newer database requires a new scan/output.

The scanner uses an empty configuration and ignore file, removes inherited
`TRIVY_*` settings, requests all severities and retains unfixed findings. It
captures CycloneDX and JSON installed-package/vulnerability reports. HIGH,
CRITICAL and UNKNOWN findings block the OS vulnerability gate, as does an
end-of-support OS. Missing or malformed inventories and scanner failures block
collection; an empty inventory is not proof that a minimal or application snap
has no vulnerabilities. Raw stdout/stderr, command results, tool/database/blob
identities and partial evidence remain available after ordinary failures.

`scan_status: PASS` means the package reports were collected and their mount/blob
binding remained consistent. `vulnerability_gate.status` separately states
whether recognized OS packages pass the conservative severity policy. Exit zero
requires both; it never authorizes a release. `signature_verified` stays false and
`runtime_reachability` stays NOT TESTED. A real finding is a successful detection,
not a test-harness failure. Inventory counts and vulnerability occurrences must
not be described as unique CVEs or as reachable defects in Aegis runtime code.

Each scanner command has a 1,800-second deadline and a 256 MiB output limit
checked during execution and before parsing. Blob/database hashes have the
inventory reader's size and time bounds. These are ordinary process/file bounds,
not a sandbox or a kernel-level deadline for stalled filesystem I/O. Run against
healthy storage, use low priority on a lab machine and monitor service continuity.
Existing evidence directories are never overwritten.

This closes a bounded live-mounted **OS-package** evidence gap. It does not cover
unmounted revisions, application dependencies without OS metadata, Go/npm/Python
or other language libraries inside snaps, assertion/publisher approval, active
revision selection, firmware advisory mapping, EEPROM, complete appliance-image
binding, trusted signing or production activation. Every required artifact must
have explicit coverage; a clean base snap does not clear an application snap or
the host OS. The full NAS-0116 checklist remains open.

Portable contract tests run on Windows and Linux:

```bash
python3 -m unittest discover -s scripts -p 'test_scan_snap_release.py' -v
```

Kernel mount/loop binding and actual Trivy scans require Linux. Contract fixtures
use test doubles for scanner responses and are not substituted for live evidence.

Primary references: [Linux loop-device sysfs ABI](https://kernel.org/doc/html/v6.18/admin-guide/abi-testing.html),
[Trivy database operation](https://trivy.dev/docs/dev/configuration/db/), and
[Trivy rootfs options](https://trivy.dev/docs/dev/guide/references/configuration/cli/trivy_rootfs/).
See also [appliance inventory](appliance-artifact-inventory.md),
[the NAS-0116 checklist](nas-0116-release-certification-checklist.md), and
[the current test report](reports/2026-11-23-snap-security-readiness.md).

Native manifest references: [Anchore's snap cataloging support](https://oss.anchore.com/docs/capabilities/snap/),
[Canonical's base-snap package manifest documentation](https://documentation.ubuntu.com/snapcraft/latest/how-to/crafting/manage-dependencies/),
[Syft 1.57.2](https://github.com/anchore/syft/releases/tag/v1.57.2), and
[Grype 0.122.1](https://github.com/anchore/grype/releases/tag/v0.122.1).
The Core mappings follow [Canonical's Core release notes](https://documentation.ubuntu.com/core/reference/release-notes/)
and [core24's declared runtime base](https://snapcraft.io/core24).
