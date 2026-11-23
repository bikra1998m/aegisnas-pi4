#!/usr/bin/env python3
"""Bind a read-only mounted snap to its blob and scan its nested OS packages.

This never mounts, installs, refreshes, executes snap payloads or admits a release.
The supplied digest must be obtained independently. A live kernel observation is
not publisher authentication, a trusted image snapshot or runtime reachability.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

import inventory_appliance as inventory
import scan_os_release as os_scan

MAX_OUTPUT = 256 * 1024**2
MAX_DB_AGE = dt.timedelta(hours=24)
RELEASE_BLOCKERS = [
    'Mounted-snap OS packages only; language dependencies and unrecognized packages need separate evidence',
    'Publisher assertions, approved revisions and complete artifact-to-image binding are not verified',
    'Firmware, device EEPROM, trusted signing and production activation remain separate requirements',
    'Live kernel/file observations cannot establish a trusted atomic image or defeat a privileged writer',
]


def read_limited(path: Path, limit=2 * 1024**2) -> str:
    with path.open('rb') as source:
        raw = source.read(limit + 1)
    if len(raw) > limit:
        raise ValueError('input exceeds size limit')
    return raw.decode('utf-8')


def unescape_mount(value: str) -> str:
    # mountinfo escapes spaces, tabs, newlines and backslashes, not shell syntax.
    if re.search(r'\\(?!040|011|012|134)', value):
        raise ValueError('invalid mountinfo escape')
    return re.sub(r'\\(040|011|012|134)', lambda m: chr(int(m[1], 8)), value)


def mount_record(text: str, root: Path) -> dict:
    matches = []
    for line in text.splitlines():
        fields = line.split()
        try:
            separator = fields.index('-')
            if separator < 6 or len(fields) != separator + 4:
                raise ValueError('malformed mountinfo entry')
            point = unescape_mount(fields[4])
            if point == str(root):
                matches.append({'mount_id': fields[0], 'device': fields[2],
                    'mount_root': unescape_mount(fields[3]), 'mount_point': point,
                    'options': fields[5], 'filesystem': fields[separator + 1],
                    'source': unescape_mount(fields[separator + 2]),
                    'super_options': fields[separator + 3]})
            elif point.startswith(str(root).rstrip('/') + '/'):
                raise ValueError('nested mount shadows snap contents')
        except (IndexError, ValueError) as exc:
            raise ValueError(str(exc)) from None
    if len(matches) != 1:
        raise ValueError('expected exactly one mount at the supplied revision root')
    result = matches[0]
    if (result['filesystem'] != 'squashfs' or result['mount_root'] != '/'
            or 'ro' not in result['options'].split(',')
            or 'ro' not in result['super_options'].split(',')
            or not re.fullmatch(r'[0-9]+:[0-9]+', result['device'])):
        raise ValueError('snap must be a whole read-only squashfs mount')
    return result


def binding(root: Path, artifact: Path) -> dict:
    if sys.platform != 'linux':
        raise ValueError('kernel snap binding requires Linux')
    if not root.is_dir():
        raise ValueError('snap root is not a directory')
    result = mount_record(read_limited(Path('/proc/self/mountinfo')), root)
    device = root.stat().st_dev
    if result['device'] != f'{os.major(device)}:{os.minor(device)}':
        raise ValueError('mount device identity mismatch')
    sysfs = Path('/sys/dev/block') / result['device']
    backing = read_limited(sysfs / 'loop/backing_file', 8192).rstrip('\n')
    if not backing.startswith('/') or backing.endswith(' (deleted)'):
        raise ValueError('loop backing file is missing or deleted')
    if Path(backing).resolve(strict=True) != artifact.resolve(strict=True):
        raise ValueError('loop device does not map the supplied snap blob')
    loop = {name: read_limited(sysfs / 'loop' / name, 64).strip()
            for name in ('offset', 'sizelimit')}
    if loop != {'offset': '0', 'sizelimit': '0'} or read_limited(sysfs / 'ro', 64).strip() != '1':
        raise ValueError('loop device is writable or maps a partial artifact')
    result.update(backing_file=backing, loop=loop, read_only=True)
    return result


def digest(path: Path) -> dict:
    value, size = inventory.regular_digest(path, {'bytes': 0,
        'deadline': time.monotonic() + 300})
    return {'sha256': value, 'bytes': size}


def check_fresh_timestamp(value, now: dt.datetime) -> None:
    try:
        # Trivy emits RFC3339Nano. Python 3.10 accepts only some fractional
        # widths; normalize to microseconds without discarding timezone or age.
        match = re.fullmatch(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})', value)
        if not match:
            raise ValueError()
        fraction = (match[2] or '').ljust(6, '0')[:6]
        updated = dt.datetime.fromisoformat(match[1] + '.' + fraction + match[3].replace('Z', '+00:00'))
        if updated.utcoffset() is None:
            raise ValueError()
    except (KeyError, TypeError, ValueError, AttributeError):
        raise ValueError('invalid vulnerability database timestamp') from None
    if updated > now + dt.timedelta(minutes=5) or now - updated > MAX_DB_AGE:
        raise ValueError('vulnerability database is stale or future-dated')


def database_version(version: dict, now: dt.datetime) -> dict:
    if not isinstance(version, dict) or version.get('Version') != os_scan.TRIVY_VERSION:
        raise ValueError('unexpected Trivy version')
    db = version.get('VulnerabilityDB')
    if not isinstance(db, dict) or type(db.get('Version')) is not int or db['Version'] != 2:
        raise ValueError('missing or unsupported vulnerability database')
    check_fresh_timestamp(db.get('UpdatedAt'), now)
    return db


def evaluate_inventory(bom, report) -> dict:
    if (not isinstance(bom, dict) or bom.get('bomFormat') != 'CycloneDX'
            or not isinstance(bom.get('components'), list) or not bom['components']
            or any(not isinstance(x, dict) or not isinstance(x.get('name'), str)
                   or not x['name'] for x in bom['components'])):
        raise ValueError('missing or malformed nested OS inventory')
    if (not isinstance(report, dict) or type(report.get('SchemaVersion')) is not int
            or report['SchemaVersion'] != 2 or not isinstance(report.get('Metadata'), dict)
            or not isinstance(report['Metadata'].get('OS'), dict)
            or not isinstance(report['Metadata']['OS'].get('Family'), str)
            or not report['Metadata']['OS']['Family'] or not isinstance(report.get('Results'), list)):
        raise ValueError('missing nested package report')
    os_metadata = report['Metadata']['OS']
    if 'EOSL' in os_metadata and type(os_metadata['EOSL']) is not bool:
        raise ValueError('invalid operating system support status')
    gate = os_scan.evaluate(report)
    packages = []
    for result in report['Results']:
        if not isinstance(result, dict) or result.get('Class') != 'os-pkgs':
            raise ValueError('unexpected or malformed nested OS result')
        rows = result.get('Packages')
        if not isinstance(rows, list) or not rows:
            raise ValueError('no installed OS packages recognized in snap')
        if any(not isinstance(row, dict) or any(not isinstance(row.get(key), str)
               or not row[key] for key in ('Name', 'Version')) for row in rows):
            raise ValueError('malformed nested package inventory')
        packages.extend(rows)
        findings = result.get('Vulnerabilities', [])
        if not isinstance(findings, list):
            raise ValueError('malformed nested vulnerability list')
        for finding in findings:
            if not isinstance(finding, dict) or any(not isinstance(finding.get(key), str)
                    or not finding[key] for key in ('PkgName', 'InstalledVersion')):
                raise ValueError('vulnerability finding lacks installed package identity')
    if not packages:
        raise ValueError('no installed OS packages recognized in snap')
    if report.get('Metadata', {}).get('OS', {}).get('EOSL') is True:
        gate['blockers'].append('snap operating system is end-of-support')
    if gate['blockers']:
        gate['status'] = 'blocked'
    gate['installed_package_records'] = len(packages)
    gate['sbom_components'] = len(bom['components'])
    return gate


def run_scanner(name, argv, output, evidence, env, timeout=1800):
    """Keep failed/partial output; bound elapsed time and ordinary output growth."""
    started = time.monotonic()
    stdout_path, stderr_path = output / (name + '.json'), output / (name + '.stderr')
    error = None
    with stdout_path.open('xb') as stdout, stderr_path.open('xb') as stderr:
        process = subprocess.Popen(argv, stdout=stdout, stderr=stderr, cwd=output, env=env)
        try:
            while process.poll() is None:
                if time.monotonic() - started > timeout:
                    raise ValueError('scanner time limit exceeded')
                if any(path.stat().st_size > MAX_OUTPUT for path in (stdout_path, stderr_path)):
                    raise ValueError('scanner output limit exceeded')
                try:
                    process.wait(timeout=0.25)
                except subprocess.TimeoutExpired:
                    pass
        except (ValueError, KeyboardInterrupt) as exc:
            process.kill()
            process.wait()
            error = str(exc) or 'scanner interrupted'
    # A fast process can exit between polling intervals. Apply the same bound
    # to both streams after exit, including stderr that is never parsed as JSON.
    if any(path.stat().st_size > MAX_OUTPUT for path in (stdout_path, stderr_path)):
        error = 'scanner output limit exceeded'
    evidence['commands'][name] = {'argv': argv, 'exit_code': process.returncode,
        'seconds': time.monotonic() - started,
        'stdout': digest(stdout_path), 'stderr': digest(stderr_path)}
    if error or process.returncode:
        raise ValueError(error or name + ' scanner failed')
    return json.loads(read_limited(stdout_path, MAX_OUTPUT))


def collect(root: Path, artifact: Path, expected: str, cache: Path, output: Path) -> dict:
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    started = time.monotonic()
    evidence = {'schema_version': 1, 'feature_id': 'NAS-0116', 'kind': 'mounted-snap-os-scan',
        'created_at': dt.datetime.now(dt.timezone.utc).isoformat(), 'commands': {},
        'scan_status': 'BLOCKED', 'root': str(root), 'artifact': str(artifact),
        'expected_sha256': expected, 'signature_verified': False,
        'runtime_reachability': 'NOT TESTED',
        'release_gate': {'status': 'BLOCKED', 'blockers': RELEASE_BLOCKERS},
        'vulnerability_gate': {'status': 'blocked', 'blockers': [], 'findings': []}}
    try:
        if not re.fullmatch(r'[0-9a-f]{64}', expected):
            raise ValueError('expected blob SHA-256 must be independently supplied lowercase hex')
        root = root.resolve(strict=True)
        # Do not resolve away a symlink at the artifact leaf before lstat checks.
        artifact = artifact.absolute()
        if artifact.suffix != '.snap' or output.resolve().is_relative_to(root):
            raise ValueError('invalid snap artifact or evidence output location')
        before = binding(root, artifact)
        blob = digest(artifact)
        if blob['sha256'] != expected:
            raise ValueError('snap blob does not match independent digest')
        evidence.update(binding=before, artifact_identity=blob)
        trivy = shutil.which('trivy')
        if not trivy:
            raise ValueError('pinned Trivy scanner is missing')
        cache = cache.resolve(strict=True)
        db_files = {name: digest(cache / 'db' / name) for name in ('metadata.json', 'trivy.db')}
        evidence['database_files'] = db_files
        # Suppress caller/configuration exclusions. Only this scope's explicit
        # severity policy determines the gate; no exception or unfixed waiver.
        config = output / 'scanner-config.yaml'
        config.write_text('{}\n', encoding='utf-8')
        ignore = output / 'scanner-ignore'
        ignore.write_text('', encoding='utf-8')
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith('TRIVY_')}
        common = [str(Path(trivy).resolve()), '--cache-dir', str(cache), '--config', str(config.resolve())]
        def run(name, args):
            return run_scanner(name, common + args, output.resolve(), evidence, env)
        version = run('version-before', ['version', '--format', 'json'])
        database = database_version(version, dt.datetime.now(dt.timezone.utc))
        evidence['database'] = database
        base = ['rootfs', '--scanners', 'vuln', '--pkg-types', 'os', '--list-all-pkgs',
            '--skip-db-update', '--skip-check-update', '--skip-java-db-update',
            '--ignorefile', str(ignore.resolve()), '--ignore-unfixed=false',
            '--severity', 'UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL', '--exit-code', '0']
        bom = run('snap-os-sbom', base + ['--format', 'cyclonedx', str(root)])
        report = run('snap-os-vulnerabilities', base + ['--format', 'json', str(root)])
        gate = evaluate_inventory(bom, report)
        if (database_version(run('version-after', ['version', '--format', 'json']),
                             dt.datetime.now(dt.timezone.utc)) != database
                or any(digest(cache / 'db' / name) != value for name, value in db_files.items())):
            raise ValueError('vulnerability database changed during scan')
        if binding(root, artifact) != before or digest(artifact) != blob:
            raise ValueError('snap binding or blob changed during scan')
        evidence.update(scan_status='PASS', vulnerability_gate=gate)
    except (OSError, ValueError, TypeError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        evidence['vulnerability_gate']['blockers'].append(str(exc) or 'scan interrupted')
    evidence['seconds'] = time.monotonic() - started
    inventory.write_new(output / 'snap-evidence.json', evidence)
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True, help='Existing read-only revision mount')
    parser.add_argument('--artifact', type=Path, required=True)
    parser.add_argument('--expected-sha256', required=True)
    parser.add_argument('--cache-dir', type=Path, required=True, help='Prepopulated Trivy database cache')
    parser.add_argument('--output', type=Path, required=True, help='New private evidence directory')
    args = parser.parse_args()
    try:
        report = collect(args.root, args.artifact, args.expected_sha256, args.cache_dir, args.output)
        print(json.dumps({k: report[k] for k in ('scan_status', 'vulnerability_gate', 'release_gate')}, indent=2))
        return 0 if report['scan_status'] == 'PASS' and report['vulnerability_gate']['status'] == 'passed' else 1
    except (OSError, ValueError) as exc:
        print('Snap scan blocked: ' + str(exc), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
