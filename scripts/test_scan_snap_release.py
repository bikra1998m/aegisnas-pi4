import copy
import datetime as dt
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import sys
import tempfile
import unittest
from unittest.mock import patch

import scan_snap_release as scan


class SnapScanTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / 'revision'
        self.root.mkdir()
        self.artifact = self.base / 'fixture.snap'
        self.artifact.write_bytes(b'synthetic-blob-not-a-real-snap')
        self.expected = hashlib.sha256(self.artifact.read_bytes()).hexdigest()
        self.cache = self.base / 'cache'
        (self.cache / 'db').mkdir(parents=True)
        for name in ('metadata.json', 'trivy.db'):
            (self.cache / 'db' / name).write_bytes(b'fixture-cache')
        self.output = self.base / 'evidence'
        self.version = {'Version': scan.os_scan.TRIVY_VERSION, 'VulnerabilityDB': {
            'Version': 2, 'UpdatedAt': dt.datetime.now(dt.timezone.utc).isoformat()}}
        self.bom = {'bomFormat': 'CycloneDX', 'components': [{'name': 'libfixture', 'version': '1'}]}
        self.report = {'SchemaVersion': 2, 'Metadata': {'OS': {'Family': 'ubuntu'}},
            'Results': [{'Class': 'os-pkgs', 'Packages': [{'Name': 'libfixture', 'Version': '1'}],
                         'Vulnerabilities': []}]}
        self.calls = []

    def runner(self, name, argv, output, evidence, env):
        self.calls.append((name, argv, env))
        evidence['commands'][name] = {'exit_code': 0, 'test_double': True}
        return copy.deepcopy(self.bom if name == 'snap-os-sbom' else
            self.report if name == 'snap-os-vulnerabilities' else self.version)

    def collect(self, expected=None, runner=None, binding=None):
        with patch.object(scan, 'binding', binding or (lambda *_: {'mount_id': '1'})), \
                patch.object(scan.shutil, 'which', return_value=sys.executable), \
                patch.object(scan, 'run_scanner', runner or self.runner):
            return scan.collect(self.root, self.artifact, self.expected if expected is None else expected,
                                self.cache, self.output)

    def test_clean_scan_never_authorizes_release(self):
        result = self.collect()
        self.assertEqual(result['scan_status'], 'PASS')
        self.assertEqual(result['vulnerability_gate']['status'], 'passed')
        self.assertEqual(result['release_gate']['status'], 'BLOCKED')
        self.assertFalse(result['signature_verified'])
        self.assertEqual(result['runtime_reachability'], 'NOT TESTED')
        self.assertEqual(len(self.calls), 4)
        self.assertEqual(json.loads((self.output / 'snap-evidence.json').read_text()), result)

    def test_high_critical_unknown_and_unfixed_findings_block(self):
        for severity in ('HIGH', 'CRITICAL', 'UNKNOWN'):
            with self.subTest(severity=severity):
                self.report['Results'][0]['Vulnerabilities'] = [{'VulnerabilityID': 'CVE-test',
                    'PkgName': 'libfixture', 'InstalledVersion': '1', 'Severity': severity}]
                gate = scan.evaluate_inventory(self.bom, self.report)
                self.assertEqual(gate['status'], 'blocked')
                self.assertEqual(len(gate['findings']), 1)

    def test_medium_findings_are_report_only(self):
        self.report['Results'][0]['Vulnerabilities'] = [{'VulnerabilityID': 'CVE-test',
            'PkgName': 'libfixture', 'InstalledVersion': '1', 'Severity': 'MEDIUM'}]
        self.assertEqual(scan.evaluate_inventory(self.bom, self.report)['status'], 'passed')

    def test_end_of_support_blocks(self):
        self.report['Metadata']['OS']['EOSL'] = True
        self.assertEqual(scan.evaluate_inventory(self.bom, self.report)['status'], 'blocked')

    def test_empty_inventory_and_unsupported_snap_do_not_pass(self):
        for bom, report in (({}, self.report), ({'bomFormat': 'CycloneDX', 'components': []}, self.report),
                            (self.bom, {}), (self.bom, {**self.report, 'Results': []})):
            with self.subTest(bom=bom, report=report), self.assertRaises(ValueError):
                scan.evaluate_inventory(bom, report)

    def test_strict_report_schema_and_package_identity(self):
        for version in (True, 2.0, '2', None):
            with self.subTest(version=version), self.assertRaises(ValueError):
                scan.evaluate_inventory(self.bom, {**self.report, 'SchemaVersion': version})
        for rows in (None, [], [{}], [{'Name': 'x'}], [{'Name': 1, 'Version': True}]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                scan.evaluate_inventory(self.bom, {**self.report, 'Results': [{'Class': 'os-pkgs', 'Packages': rows}]})

    def test_malformed_vulnerabilities_fail_closed(self):
        for rows in (None, 7, {}, [None], [{'Severity': 'HIGH'}]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.report['Results'][0]['Vulnerabilities'] = rows
                scan.evaluate_inventory(self.bom, self.report)

    def test_missing_severity_and_invalid_os_are_not_clean(self):
        self.report['Results'][0]['Vulnerabilities'] = [{'VulnerabilityID': 'CVE-test',
            'PkgName': 'libfixture', 'InstalledVersion': '1'}]
        self.assertEqual(scan.evaluate_inventory(self.bom, self.report)['status'], 'blocked')
        for metadata in (None, [], {'OS': None}, {'OS': {'Family': 1}},
                         {'OS': {'Family': 'ubuntu', 'EOSL': 'true'}}):
            with self.subTest(metadata=metadata), self.assertRaises(ValueError):
                scan.evaluate_inventory(self.bom, {**self.report, 'Metadata': metadata})

    def test_digest_mismatch_prevents_scanner_execution(self):
        result = self.collect(expected='0' * 64)
        self.assertEqual(result['scan_status'], 'BLOCKED')
        self.assertEqual(self.calls, [])

    def test_invalid_digest_retains_blocked_evidence(self):
        result = self.collect(expected='not-a-digest')
        self.assertEqual(result['scan_status'], 'BLOCKED')
        self.assertTrue((self.output / 'snap-evidence.json').exists())

    def test_existing_evidence_is_never_overwritten(self):
        self.collect()
        before = (self.output / 'snap-evidence.json').read_bytes()
        with self.assertRaises(FileExistsError):
            self.collect()
        self.assertEqual((self.output / 'snap-evidence.json').read_bytes(), before)

    def test_missing_scanner_is_blocked(self):
        with patch.object(scan, 'binding', return_value={}), patch.object(scan.shutil, 'which', return_value=None):
            result = scan.collect(self.root, self.artifact, self.expected, self.cache, self.output)
        self.assertEqual(result['scan_status'], 'BLOCKED')

    def test_database_age_version_timezone_and_future_are_checked(self):
        now = dt.datetime.now(dt.timezone.utc)
        for value in ('invalid', None, (now - dt.timedelta(days=2)).isoformat(),
                      (now + dt.timedelta(hours=1)).isoformat(), now.replace(tzinfo=None).isoformat()):
            with self.subTest(value=value), self.assertRaises(ValueError):
                scan.database_version({**self.version, 'VulnerabilityDB': {'Version': 2, 'UpdatedAt': value}}, now)
        for value in (True, 2.0, '2', None):
            with self.subTest(version=value), self.assertRaises(ValueError):
                scan.database_version({**self.version, 'VulnerabilityDB': {**self.version['VulnerabilityDB'], 'Version': value}}, now)
        with self.assertRaises(ValueError):
            scan.database_version({**self.version, 'Version': 'unknown'}, now)

    def test_stale_database_prevents_inventory_scan(self):
        self.version['VulnerabilityDB']['UpdatedAt'] = '2020-01-01T00:00:00Z'
        self.assertEqual(self.collect()['scan_status'], 'BLOCKED')
        self.assertEqual([x[0] for x in self.calls], ['version-before'])

    def test_real_trivy_nanosecond_timestamp_on_python_310(self):
        now = dt.datetime(2026, 11, 5, 7, 1, tzinfo=dt.timezone.utc)
        db = {'Version': 2, 'UpdatedAt': '2026-11-05T07:00:54.926777429Z'}
        self.assertEqual(scan.database_version({**self.version, 'VulnerabilityDB': db}, now), db)
        with self.assertRaisesRegex(ValueError, 'stale'):
            scan.database_version({**self.version, 'VulnerabilityDB': db}, now + dt.timedelta(days=2))

    def test_changed_database_is_blocked(self):
        def runner(*args):
            result = self.runner(*args)
            if args[0] == 'snap-os-vulnerabilities':
                (self.cache / 'db/trivy.db').write_bytes(b'changed')
            return result
        self.assertEqual(self.collect(runner=runner)['scan_status'], 'BLOCKED')

    def test_changed_blob_is_blocked(self):
        def runner(*args):
            result = self.runner(*args)
            if args[0] == 'snap-os-vulnerabilities':
                self.artifact.write_bytes(b'changed')
            return result
        self.assertEqual(self.collect(runner=runner)['scan_status'], 'BLOCKED')

    def test_changed_mount_is_blocked(self):
        with patch.object(scan, 'binding', side_effect=[{'mount_id': '1'}, {'mount_id': '2'}]) as bound:
            self.assertEqual(self.collect(binding=bound)['scan_status'], 'BLOCKED')

    def test_scanner_failure_retains_partial_evidence(self):
        def runner(*args):
            if args[0] == 'snap-os-vulnerabilities':
                raise ValueError('fixture scanner failed')
            return self.runner(*args)
        result = self.collect(runner=runner)
        self.assertEqual(result['scan_status'], 'BLOCKED')
        self.assertIn('snap-os-sbom', result['commands'])

    def test_ambient_trivy_filters_are_removed(self):
        with patch.dict(os.environ, {'TRIVY_SEVERITY': 'LOW', 'TRIVY_IGNORE_UNFIXED': 'true', 'TRIVY_CONFIG': 'bad'}):
            self.collect()
        for name, argv, env in self.calls:
            self.assertFalse(any(k.upper().startswith('TRIVY_') for k in env))
            if name.startswith('snap-os-'):
                self.assertIn('--ignore-unfixed=false', argv)
                self.assertIn('UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL', argv)
                self.assertIn('--skip-db-update', argv)

    def test_real_subprocess_preserves_failed_output(self):
        self.output.mkdir()
        evidence = {'commands': {}}
        with self.assertRaises(ValueError):
            scan.run_scanner('failure', [sys.executable, '-c', 'print("partial");raise SystemExit(3)'],
                             self.output, evidence, dict(os.environ))
        self.assertEqual(evidence['commands']['failure']['exit_code'], 3)
        self.assertIn(b'partial', (self.output / 'failure.json').read_bytes())

    def test_subprocess_timeout_and_output_limit(self):
        self.output.mkdir()
        for name, code, timeout in [('timeout', 'import time;time.sleep(3)', 0.05),
                                    ('output', 'print("x"*10000)', 3)]:
            with self.subTest(name=name), patch.object(scan, 'MAX_OUTPUT', 32), self.assertRaises(ValueError):
                scan.run_scanner(name, [sys.executable, '-c', code], self.output, {'commands': {}}, dict(os.environ), timeout)

    def test_fast_stderr_output_cannot_bypass_limit(self):
        self.output.mkdir()
        with patch.object(scan, 'MAX_OUTPUT', 32), self.assertRaisesRegex(ValueError, 'output limit'):
            scan.run_scanner('stderr', [sys.executable, '-c',
                'import sys;print("x"*10000,file=sys.stderr);print("{}")'],
                self.output, {'commands': {}}, dict(os.environ))

    def test_read_bound(self):
        with self.assertRaises(ValueError):
            scan.read_limited(self.artifact, 1)

    def mount(self, **changes):
        values = {'point': '/snap/core22/1', 'device': '7:1', 'root': '/', 'options': 'ro,nodev',
                  'fs': 'squashfs', 'super': 'ro,errors=continue'}
        values.update(changes)
        return '96 29 {device} {root} {point} {options} shared:50 - {fs} /dev/loop1 {super}'.format(**values)

    def test_mount_parser_and_escapes(self):
        root = PurePosixPath('/snap/core22/1')
        self.assertEqual(scan.mount_record(self.mount(), root)['device'], '7:1')
        self.assertEqual(scan.unescape_mount(r'a\040b\134c'), 'a b\\c')
        with self.assertRaises(ValueError):
            scan.unescape_mount(r'a\777b')

    def test_writable_subdirectory_wrong_filesystem_and_stacked_mounts_rejected(self):
        for change in ({'root': '/sub'}, {'options': 'rw'}, {'super': 'rw'}, {'fs': 'ext4'}, {'device': '../x'}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                scan.mount_record(self.mount(**change), PurePosixPath('/snap/core22/1'))
        for text in ('', self.mount() + '\n' + self.mount(), 'broken line',
                     self.mount() + '\n' + self.mount(point='/snap/core22/1/hidden')):
            with self.subTest(text=text), self.assertRaises(ValueError):
                scan.mount_record(text, PurePosixPath('/snap/core22/1'))

    def test_non_linux_binding_is_blocked(self):
        with patch.object(scan.sys, 'platform', 'win32'), self.assertRaises(ValueError):
            scan.binding(self.root, self.artifact)


if __name__ == '__main__':
    unittest.main()
