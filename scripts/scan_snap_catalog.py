#!/usr/bin/env python3
"""Scan shipped snap package manifests with pinned Syft and Grype.

Uses the snap cataloger, not the build-package list or an invented dpkg database.
Evidence remains bound to an existing read-only mount and its backing artifact.
No clean result authorizes release or proves full runtime dependency coverage.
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
import scan_snap_release as mounted

SYFT_VERSION = '1.57.2'
SYFT_SCHEMA = '16.1.13'
GRYPE_VERSION = '0.122.1'
BLOCKERS = [
    'Snap-manifest packages only; language libraries, unpackaged binaries and referenced base/content snaps require separate coverage',
    'Source-package attribution and vendor-specific packages require validation; findings do not establish runtime reachability',
    'Publisher assertions, approved active revisions, complete image binding and trusted release signing are not verified',
    'Firmware, EEPROM and coordinated production activation/recovery remain separate requirements',
    'Live kernel observations cannot establish an atomic trusted image or defeat a privileged writer',
]


def require_tool(value, name, version):
    if (not isinstance(value, dict) or value.get('application') != name
            or value.get('version') != version):
        raise ValueError('unexpected ' + name + ' version')
    if name == 'syft' and value.get('schemaVersion') != SYFT_SCHEMA:
        raise ValueError('unsupported Syft schema')
    if name == 'grype' and (type(value.get('supportedDbSchema')) is not int or value['supportedDbSchema'] != 6):
        raise ValueError('unsupported Grype database schema')


def database_path(value, cache: Path, now: dt.datetime) -> Path:
    if (not isinstance(value, dict) or value.get('valid') is not True
            or not isinstance(value.get('schemaVersion'), str)
            or not re.fullmatch(r'v6\.[0-9]+\.[0-9]+', value['schemaVersion'])
            or not isinstance(value.get('path'), str)):
        raise ValueError('invalid Grype database status')
    mounted.check_fresh_timestamp(value.get('built'), now)
    path = Path(value['path'])
    if not path.is_absolute() or not path.resolve(strict=True).is_relative_to(cache.resolve(strict=True)):
        raise ValueError('Grype database leaves the selected cache')
    return path


def package_records(bom, root: Path) -> dict:
    if (not isinstance(bom, dict) or not isinstance(bom.get('schema'), dict)
            or bom['schema'].get('version') != SYFT_SCHEMA
            or not isinstance(bom.get('descriptor'), dict)
            or bom['descriptor'].get('name') != 'syft'
            or bom['descriptor'].get('version') != SYFT_VERSION
            or not isinstance(bom.get('source'), dict)
            or bom['source'].get('type') != 'directory'
            or not isinstance(bom['source'].get('metadata'), dict)
            or bom['source']['metadata'].get('path') != str(root)
            or not isinstance(bom.get('artifacts'), list) or not bom['artifacts']):
        raise ValueError('missing, unsupported or incorrectly bound snap package inventory')
    packages = {}
    for item in bom['artifacts']:
        if (not isinstance(item, dict) or any(not isinstance(item.get(key), str) or not item[key]
                for key in ('id', 'name', 'version', 'type'))
                or item.get('foundBy') != 'snap-cataloger' or item['id'] in packages):
            raise ValueError('invalid, unversioned or duplicate snap package record')
        packages[item['id']] = item
    return packages


def distro_selection(bom: dict, packages: dict) -> dict:
    distro = bom.get('distro')
    if not isinstance(distro, dict):
        return {}
    if distro.get('id') == 'ubuntu' and distro.get('versionID') in ('22.04', '24.04'):
        return {'value': 'ubuntu:' + distro['versionID'], 'basis': 'inventory OS identity'}
    if (distro.get('id') == 'ubuntu-core' and distro.get('versionID') in ('22', '24')
            and packages and all(isinstance(p.get('metadata'), dict)
                and p['metadata'].get('snapType') == 'base'
                and any(isinstance(location, dict) and location.get('path') == '/usr/share/snappy/dpkg.yaml'
                        for location in p.get('locations', [])) for p in packages.values())):
        # Canonical documents these base-to-Ubuntu release relationships. Never
        # derive this from the host OS or an application's build environment.
        return {'value': 'ubuntu:' + distro['versionID'] + '.04',
                'basis': 'Canonical Ubuntu Core base mapping and shipped dpkg.yaml',
                'observed_id': 'ubuntu-core', 'observed_version': distro['versionID']}
    return {}


def evaluate(report, packages: dict, bom: dict) -> dict:
    if (not isinstance(report, dict) or not isinstance(report.get('descriptor'), dict)
            or report['descriptor'].get('name') != 'grype'
            or report['descriptor'].get('version') != GRYPE_VERSION
            or not isinstance(report.get('matches'), list)
            or not isinstance(report.get('ignoredMatches', []), list)):
        raise ValueError('invalid Grype vulnerability report')
    blockers, findings = [], []
    unsupported_types = sorted({p['type'] for p in packages.values()} - {'deb'})
    if unsupported_types:
        blockers.append('unsupported snap package types require separate coverage: ' + ', '.join(unsupported_types))
    if report.get('ignoredMatches'):
        blockers.append('ignored vulnerability matches require review; this collector permits no waiver')
    distro = bom.get('distro')
    selected = distro_selection(bom, packages)
    # A manifest alone does not justify borrowing the host's OS or assuming that
    # the build environment's distro is the package's supported runtime distro.
    if any(p['type'] in ('deb', 'rpm', 'apk') for p in packages.values()):
        if not isinstance(distro, dict) or not distro.get('id') or not distro.get('versionID'):
            blockers.append('OS package distro identity is absent; base/build-host inference is not permitted')
        elif not selected:
            blockers.append('OS package distro is outside the supported Ubuntu/Core 22/24 mappings')
        observed = report.get('distro')
        if (selected and (not isinstance(observed, dict) or observed.get('name') != 'ubuntu'
                or observed.get('version') != selected['value'].split(':')[1])):
            blockers.append('vulnerability scanner did not use the inventory-bound OS distro')
    unmapped = sum(p.get('metadataType') == 'snap-entry' and p['type'] == 'deb' for p in packages.values())
    if unmapped:
        blockers.append(f'{unmapped} snap Debian records lack independently validated binary-to-source package attribution')
    for match in report['matches']:
        if not isinstance(match, dict):
            raise ValueError('invalid vulnerability match')
        vulnerability, artifact = match.get('vulnerability'), match.get('artifact')
        if (not isinstance(vulnerability, dict) or not isinstance(vulnerability.get('id'), str)
                or not vulnerability['id'] or vulnerability.get('severity') not in
                    ('Negligible', 'Low', 'Medium', 'High', 'Critical', 'Unknown')
                or not isinstance(artifact, dict) or artifact.get('id') not in packages):
            raise ValueError('malformed vulnerability or unknown matched package')
        original = packages[artifact['id']]
        if any(artifact.get(key) != original[key] for key in ('name', 'version', 'type')):
            raise ValueError('matched package differs from inventoried package')
        if vulnerability['severity'] in ('High', 'Critical', 'Unknown'):
            findings.append({'id': vulnerability['id'], 'package_id': artifact['id'],
                'package': artifact['name'], 'version': artifact['version'],
                'severity': vulnerability['severity'], 'fix': vulnerability.get('fix')})
    if findings:
        blockers.append(f'{len(findings)} high, critical or unknown-severity manifest-package findings')
    return {'status': 'blocked' if blockers else 'passed', 'blockers': blockers,
            'findings': findings, 'package_records': len(packages), 'match_records': len(report['matches']),
            'source_attribution_pending': unmapped, 'distro_selection': selected}


def collect(root: Path, artifact: Path, expected: str, cache: Path, output: Path) -> dict:
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    started = time.monotonic()
    evidence = {'schema_version': 1, 'feature_id': 'NAS-0116', 'kind': 'mounted-snap-manifest-scan',
        'created_at': dt.datetime.now(dt.timezone.utc).isoformat(), 'commands': {},
        'scan_status': 'BLOCKED', 'root': str(root), 'artifact': str(artifact),
        'expected_sha256': expected, 'signature_verified': False, 'runtime_reachability': 'NOT TESTED',
        'release_gate': {'status': 'BLOCKED', 'blockers': BLOCKERS},
        'vulnerability_gate': {'status': 'blocked', 'blockers': [], 'findings': []}}
    try:
        if not re.fullmatch(r'[0-9a-f]{64}', expected):
            raise ValueError('expected blob SHA-256 must be independently supplied lowercase hex')
        root, artifact, cache = root.resolve(strict=True), artifact.absolute(), cache.resolve(strict=True)
        if artifact.suffix != '.snap' or output.resolve().is_relative_to(root):
            raise ValueError('invalid snap artifact or evidence output location')
        before = mounted.binding(root, artifact)
        blob = mounted.digest(artifact)
        if blob['sha256'] != expected:
            raise ValueError('snap blob does not match independent digest')
        evidence.update(binding=before, artifact_identity=blob)
        binaries = {name: shutil.which(name) for name in ('syft', 'grype')}
        if not all(binaries.values()):
            raise ValueError('pinned Syft/Grype tools are missing')
        evidence['tools'] = {name: mounted.digest(Path(path)) for name, path in binaries.items()}
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith(('SYFT_', 'GRYPE_', 'TRIVY_'))}
        configs = {'syft': {'check-for-app-update': False, 'exclude': []},
            'grype': {'check-for-app-update': False, 'ignore': [], 'exclude': [],
                'only-fixed': False, 'only-notfixed': False, 'ignore-wontfix': '', 'vex-documents': [],
                'db': {'cache-dir': str(cache), 'auto-update': False, 'validate-by-hash-on-start': True,
                       'validate-age': True, 'max-allowed-built-age': '24h'}}}
        for name, config in configs.items():
            (output / (name + '-config.yaml')).write_text(json.dumps(config), encoding='utf-8')
        def run(label, tool, args):
            argv = [str(Path(binaries[tool]).resolve()), '--config', str((output / (tool + '-config.yaml')).resolve()), *args]
            return mounted.run_scanner(label, argv, output.resolve(), evidence, env)
        for name, version in (('syft', SYFT_VERSION), ('grype', GRYPE_VERSION)):
            require_tool(run(name + '-version', name, ['version', '-o', 'json']), name, version)
        status = run('database-before', 'grype', ['db', 'status', '-o', 'json'])
        db_path = database_path(status, cache, dt.datetime.now(dt.timezone.utc))
        db_identity = mounted.digest(db_path)
        evidence.update(database=status, database_identity=db_identity)
        bom = run('snap-sbom', 'syft', ['scan', 'dir:' + str(root), '--select-catalogers', 'snap',
                                     '--parallelism', '1', '-o', 'syft-json'])
        packages = package_records(bom, root)
        selected = distro_selection(bom, packages)
        evidence['distro_selection'] = selected
        args = ['sbom:' + str((output / 'snap-sbom.json').resolve()), '-o', 'json']
        if selected:
            args.extend(['--distro', selected['value']])
        report = run('snap-vulnerabilities', 'grype', args)
        gate = evaluate(report, packages, bom)
        after = run('database-after', 'grype', ['db', 'status', '-o', 'json'])
        database_path(after, cache, dt.datetime.now(dt.timezone.utc))
        if after != status or mounted.digest(db_path) != db_identity:
            raise ValueError('vulnerability database changed during scan')
        if mounted.binding(root, artifact) != before or mounted.digest(artifact) != blob:
            raise ValueError('snap binding or blob changed during scan')
        if any(mounted.digest(Path(path)) != evidence['tools'][name] for name, path in binaries.items()):
            raise ValueError('evidence tool changed during scan')
        evidence.update(scan_status='PASS', vulnerability_gate=gate)
    except (OSError, ValueError, TypeError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        evidence['vulnerability_gate']['blockers'].append(str(exc) or 'scan interrupted')
    evidence['seconds'] = time.monotonic() - started
    inventory.write_new(output / 'snap-evidence.json', evidence)
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--artifact', type=Path, required=True)
    parser.add_argument('--expected-sha256', required=True)
    parser.add_argument('--cache-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        report = collect(args.root, args.artifact, args.expected_sha256, args.cache_dir, args.output)
        print(json.dumps({k: report[k] for k in ('scan_status', 'vulnerability_gate', 'release_gate')}, indent=2))
        return 0 if report['scan_status'] == 'PASS' and report['vulnerability_gate']['status'] == 'passed' else 1
    except (OSError, ValueError) as exc:
        print('Snap catalog scan blocked: ' + str(exc), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
