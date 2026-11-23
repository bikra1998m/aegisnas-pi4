import copy
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import scan_snap_catalog as scan


class SnapCatalogTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.root = self.base / 'revision'
        self.root.mkdir()
        self.artifact = self.base / 'fixture.snap'
        self.artifact.write_bytes(b'fixture blob')
        self.expected = hashlib.sha256(self.artifact.read_bytes()).hexdigest()
        self.cache = self.base / 'cache'
        self.cache.mkdir()
        self.db = self.cache / 'vulnerability.db'
        self.db.write_bytes(b'fixture database')
        self.output = self.base / 'evidence'
        self.tools = {}
        for name in ('syft', 'grype'):
            path = self.base / name
            path.write_bytes(b'fixture tool')
            self.tools[name] = str(path)
        self.status = {'schemaVersion': 'v6.1.10', 'valid': True, 'path': str(self.db),
                       'built': dt.datetime.now(dt.timezone.utc).isoformat()}
        self.package = {'id': 'package1', 'name': 'libfixture', 'version': '1.0',
                        'type': 'deb', 'foundBy': 'snap-cataloger'}
        self.bom = {'schema': {'version': scan.SYFT_SCHEMA}, 'source': {
            'type': 'directory', 'metadata': {'path': str(self.root)}},
            'descriptor': {'name': 'syft', 'version': scan.SYFT_VERSION},
            'distro': {'id': 'ubuntu', 'versionID': '22.04'}, 'artifacts': [self.package]}
        self.report = {'descriptor': {'name': 'grype', 'version': scan.GRYPE_VERSION},
                       'distro': {'name': 'ubuntu', 'version': '22.04'}, 'matches': [], 'ignoredMatches': []}
        self.calls = []

    def runner(self, label, argv, output, evidence, env):
        self.calls.append((label, argv, env))
        evidence['commands'][label] = {'exit_code': 0, 'test_double': True}
        values = {'syft-version': {'application': 'syft', 'version': scan.SYFT_VERSION, 'schemaVersion': scan.SYFT_SCHEMA},
            'grype-version': {'application': 'grype', 'version': scan.GRYPE_VERSION, 'supportedDbSchema': 6},
            'database-before': self.status, 'database-after': self.status,
            'snap-sbom': self.bom, 'snap-vulnerabilities': self.report}
        return copy.deepcopy(values[label])

    def collect(self, runner=None, expected=None):
        with patch.object(scan.mounted, 'binding', return_value={'mount_id': '1'}), \
                patch.object(scan.shutil, 'which', side_effect=self.tools.get), \
                patch.object(scan.mounted, 'run_scanner', side_effect=runner or self.runner):
            return scan.collect(self.root, self.artifact, self.expected if expected is None else expected,
                                self.cache, self.output)

    def match(self, severity='High'):
        return {'vulnerability': {'id': 'CVE-fixture', 'severity': severity, 'fix': {'state': 'not-fixed'}},
                'artifact': copy.deepcopy(self.package)}

    def test_clean_catalog_is_not_release_admission(self):
        result = self.collect()
        self.assertEqual(result['scan_status'], 'PASS')
        self.assertEqual(result['vulnerability_gate']['status'], 'passed')
        self.assertEqual(result['release_gate']['status'], 'BLOCKED')
        self.assertFalse(result['signature_verified'])
        self.assertEqual(len(self.calls), 6)
        self.assertEqual(json.loads((self.output / 'snap-evidence.json').read_text()), result)

    def test_high_critical_unknown_and_unfixed_block(self):
        packages = {self.package['id']: self.package}
        for severity in ('High', 'Critical', 'Unknown'):
            with self.subTest(severity=severity):
                self.report['matches'] = [self.match(severity)]
                self.assertEqual(scan.evaluate(self.report, packages, self.bom)['status'], 'blocked')

    def test_lower_severities_are_report_only(self):
        for severity in ('Negligible', 'Low', 'Medium'):
            with self.subTest(severity=severity):
                self.report['matches'] = [self.match(severity)]
                self.assertEqual(scan.evaluate(self.report, {'package1': self.package}, self.bom)['status'], 'passed')

    def test_ignored_matches_are_not_a_waiver(self):
        self.report['ignoredMatches'] = [self.match()]
        result = self.collect()
        self.assertEqual(result['scan_status'], 'PASS')
        self.assertEqual(result['vulnerability_gate']['status'], 'blocked')

    def test_missing_distro_is_not_borrowed_from_host(self):
        self.bom.pop('distro')
        result = self.collect()
        self.assertEqual(result['scan_status'], 'PASS')
        self.assertIn('distro identity', result['vulnerability_gate']['blockers'][0])

    def test_unqualified_and_old_distro_cannot_pass(self):
        for distro in ({'id': 'ubuntu', 'versionID': '18.04'}, {'id': 'debian', 'versionID': '12'}):
            with self.subTest(distro=distro):
                self.bom['distro'] = distro
                result = scan.evaluate(self.report, {'package1': self.package}, self.bom)
                self.assertEqual(result['status'], 'blocked')
        self.package['type'] = 'unknown-package-format'
        self.assertEqual(scan.evaluate(self.report, {'package1': self.package}, self.bom)['status'], 'blocked')

    def test_core_mapping_requires_base_manifest_provenance(self):
        self.bom['distro'] = {'id': 'ubuntu-core', 'versionID': '22'}
        packages = {'package1': self.package}
        self.assertEqual(scan.distro_selection(self.bom, packages), {})
        self.package.update(metadataType='snap-entry', metadata={'snapType': 'base'},
                            locations=[{'path': '/usr/share/snappy/dpkg.yaml'}])
        selected = scan.distro_selection(self.bom, packages)
        self.assertEqual(selected['value'], 'ubuntu:22.04')
        gate = scan.evaluate(self.report, packages, self.bom)
        self.assertEqual(gate['status'], 'blocked')
        self.assertEqual(gate['source_attribution_pending'], 1)

    def test_missing_scanner_distro_cannot_be_zero_finding_clearance(self):
        self.report['distro'] = {'name': '', 'version': ''}
        self.assertEqual(scan.evaluate(self.report, {'package1': self.package}, self.bom)['status'], 'blocked')

    def test_wrong_source_schema_tool_and_empty_inventory_block(self):
        cases = []
        for field, value in (('schema', {'version': 'unknown'}), ('descriptor', {}),
                             ('source', {'type': 'directory', 'metadata': {'path': 'elsewhere'}}), ('artifacts', [])):
            cases.append({**self.bom, field: value})
        for bom in cases:
            with self.subTest(bom=bom), self.assertRaises(ValueError):
                scan.package_records(bom, self.root)

    def test_duplicate_unversioned_and_wrong_cataloger_rejected(self):
        for artifacts in ([self.package, self.package], [{**self.package, 'version': ''}],
                          [{**self.package, 'foundBy': 'build-packages'}], [{**self.package, 'id': 1}]):
            with self.subTest(artifacts=artifacts), self.assertRaises(ValueError):
                scan.package_records({**self.bom, 'artifacts': artifacts}, self.root)

    def test_match_must_refer_to_exact_cataloged_package(self):
        for key, value in (('id', 'other'), ('name', 'other'), ('version', '2'), ('type', 'rpm')):
            with self.subTest(key=key), self.assertRaises(ValueError):
                item = self.match()
                item['artifact'][key] = value
                scan.evaluate({**self.report, 'matches': [item]}, {'package1': self.package}, self.bom)

    def test_malformed_reports_are_not_clean(self):
        for report in ({}, {**self.report, 'matches': None}, {**self.report, 'ignoredMatches': {}},
                       {**self.report, 'matches': [None]}, {**self.report, 'matches': [self.match('invalid')]}):
            with self.subTest(report=report), self.assertRaises(ValueError):
                scan.evaluate(report, {'package1': self.package}, self.bom)

    def test_database_schema_validity_freshness_and_location(self):
        now = dt.datetime.now(dt.timezone.utc)
        self.assertEqual(scan.database_path(self.status, self.cache, now), self.db)
        for key, value in (('schemaVersion', 6), ('schemaVersion', 'v5.1.0'), ('valid', 'true'),
                           ('valid', 1), ('built', '2020-01-01T00:00:00Z'), ('path', str(self.artifact))):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                scan.database_path({**self.status, key: value}, self.cache, now)

    def test_versions_and_supported_schema_are_pinned(self):
        for value in ({}, {'application': 'grype', 'version': scan.GRYPE_VERSION, 'supportedDbSchema': 6.0},
                       {'application': 'grype', 'version': 'wrong', 'supportedDbSchema': 6}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                scan.require_tool(value, 'grype', scan.GRYPE_VERSION)

    def test_mismatched_blob_prevents_scanner(self):
        self.assertEqual(self.collect(expected='0' * 64)['scan_status'], 'BLOCKED')
        self.assertEqual(self.calls, [])

    def test_changed_blob_database_and_tool_block(self):
        for name, path in (('blob', self.artifact), ('database', self.db), ('tool', Path(self.tools['syft']))):
            with self.subTest(name=name):
                self.output = self.base / ('evidence-' + name)
                original = path.read_bytes()
                def runner(*args):
                    result = self.runner(*args)
                    if args[0] == 'snap-vulnerabilities':
                        path.write_bytes(b'changed')
                    return result
                self.assertEqual(self.collect(runner=runner)['scan_status'], 'BLOCKED')
                path.write_bytes(original)

    def test_missing_tools_and_scanner_failures_retain_evidence(self):
        self.tools['grype'] = None
        result = self.collect()
        self.assertEqual(result['scan_status'], 'BLOCKED')
        self.assertTrue((self.output / 'snap-evidence.json').exists())

    def test_ambient_exclusions_and_fix_filters_removed(self):
        with patch.dict(os.environ, {'GRYPE_ONLY_FIXED': 'true', 'GRYPE_EXCLUDE': '**', 'SYFT_EXCLUDE': '**'}):
            self.collect()
        for _, _, env in self.calls:
            self.assertFalse(any(k.startswith(('GRYPE_', 'SYFT_')) for k in env))
        config = json.loads((self.output / 'grype-config.yaml').read_text())
        self.assertFalse(config['only-fixed'])
        self.assertEqual(config['ignore'], [])
        self.assertFalse(config['db']['auto-update'])
        self.assertEqual(config['db']['max-allowed-built-age'], '24h')

    def test_prior_evidence_is_never_overwritten(self):
        self.collect()
        with self.assertRaises(FileExistsError):
            self.collect()


if __name__ == '__main__':
    unittest.main()
