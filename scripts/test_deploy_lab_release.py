import hashlib
from contextlib import closing
import io
import json
import os
from pathlib import Path
import sqlite3
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import deploy_lab_release as deploy
import release_security as security


class Crash(BaseException):
    pass


class FakeRuntime:
    def __init__(self, layout):
        self.layout = layout
        self.running = set((*deploy.CORE, 'freeradius'))
        self.starts, self.stops = [], 0
        self.failure = None
        self.readiness = {'config_valid':True,'database_exists':True,
            'database_path':str(layout.state/'data.db'), 'current_schema_version':1,
            'target_schema_version':2, 'rehearsal':{'ran':True,'succeeded':True,'result_schema_version':2}}
        self.tamper_backup = None
        self.commands = []

    def active(self, unit): return unit in self.running

    def run(self, argv, timeout=180):
        self.commands.append(argv)
        if argv[:2] == ['systemctl','daemon-reload']: return b''
        if argv[:3] == ['nft','list','ruleset']: return b'table inet fixture { }\n'
        if argv[0] == 'nft': return b''
        if argv[1] == 'upgrade-readiness': return json.dumps(self.readiness).encode()
        if argv[1] == 'migrate':
            with closing(sqlite3.connect(self.layout.state/'data.db')) as c:
                c.execute("INSERT INTO fixture VALUES ('candidate write')")
                c.commit()
            (self.layout.root/'etc/freeradius/3.0/generated').write_text('candidate config')
            if self.failure == 'migration': raise RuntimeError('fixture migration failure')
            return b'ok'
        raise AssertionError(argv)

    def stop(self):
        self.stops += 1
        self.running.clear()
        if self.failure == 'stop' and self.stops == 1: raise RuntimeError('fixture stop failure')

    def start(self, units):
        self.starts.append(list(units))
        self.running.update(units)

    def health(self, units):
        assert set(units).issubset(self.running)
        if (self.layout.prefix/'bin').is_symlink() and self.failure == 'health':
            if self.tamper_backup:
                self.tamper_backup.write_text('tampered snapshot')
            raise RuntimeError('fixture unhealthy candidate')


class LabDeploymentTests(unittest.TestCase):
    def setUp(self):
        previous_umask = os.umask(0o077)
        self.addCleanup(os.umask, previous_umask)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.layout = deploy.Layout(self.root)
        for path in (self.layout.prefix/'bin', self.layout.prefix/'admin-ui', self.layout.releases,
                     self.layout.transactions, self.layout.units, self.layout.state,
                     self.layout.config.parent, self.root/'etc/default', self.root/'etc/freeradius/3.0',
                     self.root/'etc/dnsmasq.d', self.root/'etc/netplan'):
            path.mkdir(parents=True, exist_ok=True)
        self.layout.transactions.chmod(0o700)
        self.layout.config.write_text('original configuration')
        (self.root/'etc/default/aegisnas').write_text('PRIVATE_FIXTURE=value')
        (self.root/'etc/freeradius/3.0/generated').write_text('original radius config')
        (self.layout.prefix/'bin/aegis-admin').write_text('old binary')
        (self.layout.prefix/'admin-ui/index.html').write_text('old UI')
        (self.layout.prefix/'BUILD_COMMIT').write_text('b'*40+'\n')
        with closing(sqlite3.connect(self.layout.state/'data.db')) as c:
            c.execute('CREATE TABLE fixture (value TEXT)')
            c.execute("INSERT INTO fixture VALUES ('original row')")
            c.commit()
        self.transaction = self.layout.transactions/'fixture'
        self.transaction.mkdir(mode=0o700)
        self.candidate = self.layout.releases/'candidate'
        self.commit = 'a'*40
        self.artifact = self.root/'candidate.tar.gz'
        self.mock_gate = patch.object(security,'check',return_value={'status':'passed'})
        self.mock_gate.start();self.addCleanup(self.mock_gate.stop)
        self.mock_arch = patch.object(deploy.platform,'machine',return_value='x86_64')
        self.mock_arch.start();self.addCleanup(self.mock_arch.stop)
        self.files = {'release.json':json.dumps({'schema_version':1,'source_commit':self.commit,
            'repository':'owner/repo','platform':'linux-amd64','release_sequence':12}).encode(),
            'SOURCE_COMMIT':(self.commit+'\n').encode(),
            'security/evidence.json':json.dumps({'source':{'commit':self.commit}}).encode(),
            'web/admin-ui/dist/index.html':b'new UI'}
        elf = bytearray(20);elf[:6]=b'\x7fELF\x02\x01';elf[18:20]=(62).to_bytes(2,'little')
        for name in ('aegis-admin',*deploy.APPS):self.files['bin/'+name]=bytes(elf)+name.encode()
        self.archive()
        self.identity = deploy.prepare_candidate(self.artifact,security.digest(self.artifact),self.commit,'owner/repo',self.candidate)
        self.runtime = FakeRuntime(self.layout)

    def archive(self, extra=None):
        files = dict(self.files)
        files['SHA256SUMS']=''.join(f'{hashlib.sha256(data).hexdigest()}  ./{name}\n' for name,data in files.items()).encode()
        files.update(extra or {})
        with tarfile.open(self.artifact,'w:gz') as tar:
            for name,data in files.items():
                info=tarfile.TarInfo(name);info.size=len(data);tar.addfile(info,io.BytesIO(data))

    def symlink_capability(self):
        link=self.root/'link-probe'
        try:link.symlink_to(self.layout.prefix,target_is_directory=True)
        except OSError:self.skipTest('directory symlink privilege unavailable')
        else:link.unlink()

    def activate(self):
        return deploy.activate(self.layout,self.transaction,self.candidate,self.runtime,self.identity)

    def state(self): return json.loads((self.transaction/'transaction.json').read_text())

    def rows(self):
        with closing(sqlite3.connect(self.layout.state/'data.db')) as c:return c.execute('SELECT value FROM fixture').fetchall()

    def assert_restored(self):
        self.assertEqual(self.state()['phase'],'rolled_back')
        self.assertEqual(self.rows(),[('original row',)])
        self.assertEqual((self.layout.prefix/'bin/aegis-admin').read_text(),'old binary')
        self.assertEqual((self.layout.prefix/'admin-ui/index.html').read_text(),'old UI')
        self.assertEqual((self.layout.prefix/'BUILD_COMMIT').read_text().strip(),'b'*40)
        self.assertEqual((self.root/'etc/freeradius/3.0/generated').read_text(),'original radius config')
        self.assertFalse((self.layout.prefix/'lab-deployment.json').exists())
        self.assertFalse(self.layout.block.exists())
        self.assertTrue(set(deploy.CORE).issubset(self.runtime.running))

    def test_activation_preserves_rows_and_inactive_services_without_production_claim(self):
        self.symlink_capability()
        state=self.activate()
        self.assertEqual(state['phase'],'active')
        self.assertFalse(state['production_activation_authorized'])
        self.assertEqual(self.rows(),[('original row',),('candidate write',)])
        self.assertNotIn('aegis-telemetry',self.runtime.running)
        self.assertNotIn('aegis-ai-lite',self.runtime.running)
        self.assertFalse(self.layout.block.exists())
        self.assertEqual((self.layout.prefix/'admin-ui/index.html').read_text(),'new UI')
        self.assertFalse((self.candidate/'admission.json').exists())
        receipt=json.loads((self.layout.prefix/'lab-deployment.json').read_text())
        self.assertFalse(receipt['signature_verified'])
        self.assertEqual(receipt['source_commit'],self.commit)

    def test_migration_failure_restores_payload_database_and_generated_configuration(self):
        self.symlink_capability()
        self.runtime.failure='migration'
        with self.assertRaisesRegex(RuntimeError,'previous deployment restored'):self.activate()
        self.assert_restored()
        self.assertIn(['nft','-f',str(self.transaction/'nft-ruleset.nft')],self.runtime.commands)
        with closing(sqlite3.connect(self.transaction/'failed-state/var/lib/aegisnas/data.db')) as c:
            self.assertIn(('candidate write',),c.execute('SELECT value FROM fixture').fetchall())

    def test_failed_health_restores_previous_state(self):
        self.symlink_capability()
        self.runtime.failure='health'
        with self.assertRaisesRegex(RuntimeError,'previous deployment restored'):self.activate()
        self.assert_restored()

    def test_partial_stop_failure_restarts_previous_services_without_restoring_unmade_snapshot(self):
        self.runtime.failure='stop'
        with self.assertRaisesRegex(RuntimeError,'previous deployment restored'):self.activate()
        self.assert_restored()
        self.assertFalse(self.state()['snapshots_complete'])

    def test_snapshot_failure_leaves_original_data_and_restarts_services(self):
        with patch.object(deploy,'snapshot',side_effect=OSError('copy failed')):
            with self.assertRaisesRegex(RuntimeError,'previous deployment restored'):self.activate()
        self.assert_restored()

    def test_tampered_backup_fails_closed_and_keeps_startup_interlocked(self):
        self.symlink_capability()
        self.runtime.failure='health'
        self.runtime.tamper_backup=self.transaction/'snapshots/etc/aegisnas/config.yaml'
        with self.assertRaisesRegex(RuntimeError,'automatic recovery failed'):self.activate()
        self.assertEqual(self.state()['phase'],'recovery_required')
        self.assertTrue(self.layout.block.exists())
        self.assertFalse(self.runtime.running)

    def test_tampered_network_backup_cannot_be_executed(self):
        self.symlink_capability()
        self.runtime.failure='health'
        self.runtime.tamper_backup=self.transaction/'nft-ruleset.nft'
        with self.assertRaisesRegex(RuntimeError,'automatic recovery failed'):self.activate()
        self.assertTrue(self.layout.block.exists())
        self.assertNotIn(['nft','-f',str(self.transaction/'nft-ruleset.nft')],self.runtime.commands)

    def test_rehearsal_failure_never_stops_services(self):
        self.runtime.readiness['rehearsal']['succeeded']=False
        with self.assertRaisesRegex(ValueError,'rehearsal'):self.activate()
        self.assertEqual(self.runtime.stops,0)
        self.assertFalse(self.layout.block.exists())

    def test_nonstandard_database_is_rejected_without_stopping_services(self):
        self.runtime.readiness['database_path']=str(self.root/'outside.db')
        with self.assertRaisesRegex(ValueError,'database layout'):self.activate()
        self.assertEqual(self.runtime.stops,0)

    def test_prepared_payload_tampering_is_rejected_before_maintenance(self):
        (self.candidate/'bin/aegis-admin').write_bytes(b'tampered')
        with self.assertRaisesRegex(ValueError,'checksum'):self.activate()
        self.assertEqual(self.runtime.stops,0)

    def test_evidence_is_rechecked_before_activation(self):
        with patch.object(security,'check',return_value={'status':'blocked','blockers':['stale']}):
            with self.assertRaisesRegex(ValueError,'evidence blocked'):self.activate()
        self.assertEqual(self.runtime.stops,0)

    def test_existing_interlock_is_not_overwritten(self):
        self.layout.block.write_text('other-transaction\n')
        with self.assertRaisesRegex(ValueError,'incomplete deployment'):self.activate()
        self.assertEqual(self.layout.block.read_text(),'other-transaction\n')
        self.assertEqual(self.runtime.stops,0)

    def test_unknown_systemd_interlock_is_not_overwritten(self):
        dropin=self.layout.units/(deploy.CORE[0]+'.service.d')/'40-aegis-lab-deployment.conf'
        dropin.parent.mkdir();dropin.write_text('operator policy')
        with self.assertRaisesRegex(ValueError,'interlock differs'):self.activate()
        self.assertEqual(dropin.read_text(),'operator policy')
        self.assertEqual(self.runtime.stops,0)

    def test_interrupted_phases_can_restore_before_service_restart(self):
        self.symlink_capability()
        original=deploy.set_phase
        def crash_at_migrating(transaction,state,phase):
            original(transaction,state,phase)
            if phase=='migrating':raise Crash()
        with patch.object(deploy,'set_phase',side_effect=crash_at_migrating):
            with self.assertRaises(Crash):self.activate()
        self.assertTrue(self.layout.block.exists())
        deploy.rollback(self.layout,self.transaction,self.runtime,self.state())
        self.assert_restored()

    def test_interrupt_after_migration_restores_schema_before_old_binaries_start(self):
        self.symlink_capability()
        original=deploy.set_phase
        def crash_at_start(transaction,state,phase):
            original(transaction,state,phase)
            if phase=='starting_candidate':raise Crash()
        with patch.object(deploy,'set_phase',side_effect=crash_at_start):
            with self.assertRaises(Crash):self.activate()
        self.assertIn(('candidate write',),self.rows())
        self.assertTrue(self.layout.block.exists())
        deploy.rollback(self.layout,self.transaction,self.runtime,self.state())
        self.assert_restored()

    def test_recovery_layout_allows_missing_live_config_and_database_directories(self):
        self.layout.config.parent.rename(self.root/'saved-config')
        self.layout.state.rename(self.root/'saved-state')
        deploy.validate_layout(self.layout,recovering=True)
        with self.assertRaises(FileNotFoundError):deploy.validate_layout(self.layout)

    def test_interrupted_database_restore_can_be_retried(self):
        self.symlink_capability()
        self.runtime.failure='health'
        original=deploy.copy_tree
        def interrupted_copy(source,target):
            if target == self.layout.state.with_name('.aegisnas.lab-restore'):raise Crash()
            return original(source,target)
        with patch.object(deploy,'copy_tree',side_effect=interrupted_copy):
            with self.assertRaises(Crash):self.activate()
        self.assertFalse(self.layout.state.exists())
        deploy.validate_layout(self.layout,recovering=True)
        deploy.rollback(self.layout,self.transaction,self.runtime,self.state())
        self.assert_restored()

    def test_bad_archive_digest_does_not_publish_release(self):
        dest=self.layout.releases/'bad'
        with self.assertRaisesRegex(ValueError,'approved digest'):
            deploy.prepare_candidate(self.artifact,'0'*64,self.commit,'owner/repo',dest)
        self.assertFalse(dest.exists())

    def test_missing_executable_and_wrong_machine_are_rejected(self):
        del self.files['bin/aegis-portal'];self.archive()
        with self.assertRaisesRegex(ValueError,'missing a required binary'):
            deploy.prepare_candidate(self.artifact,security.digest(self.artifact),self.commit,'owner/repo',self.layout.releases/'missing')
        self.files['bin/aegis-portal']=b'not an executable';self.archive()
        with self.assertRaisesRegex(ValueError,'architecture mismatch'):
            deploy.prepare_candidate(self.artifact,security.digest(self.artifact),self.commit,'owner/repo',self.layout.releases/'wrong')

    def test_archive_cannot_supply_a_production_admission_receipt(self):
        self.files['admission.json']=b'{}';self.archive()
        with self.assertRaisesRegex(ValueError,'own admission receipt'):
            deploy.prepare_candidate(self.artifact,security.digest(self.artifact),self.commit,'owner/repo',self.layout.releases/'spoofed')

    def test_snapshot_rejects_escaping_links(self):
        self.symlink_capability()
        link=self.layout.state/'outside';link.symlink_to(self.root/'etc/default/aegisnas')
        with self.assertRaisesRegex(ValueError,'escapes'):deploy.snapshot(self.layout,self.transaction)

    def signed_report(self):
        return {'signature_reverified':True,'manifest':self.identity['manifest'],
                'artifact_sha256':self.identity['artifact_sha256']}

    def signed_context(self):
        return {'artifact':self.artifact,'policy':self.root/'trusted-policy.json','state':self.root/'persistent-admission'}

    def test_signed_activation_reverifies_twice_and_exposes_the_trusted_current_pointer(self):
        self.symlink_capability()
        with patch.object(deploy.reverify_release,'reverify',return_value=self.signed_report()) as verify:
            state=deploy.activate(self.layout,self.transaction,self.candidate,self.runtime,self.identity,
                                  admission_context=self.signed_context())
        self.assertEqual(verify.call_count,2)
        self.assertTrue(state['signature_verified'])
        self.assertEqual((self.layout.prefix/'current').resolve(),self.candidate)
        receipt=json.loads((self.layout.prefix/'lab-deployment.json').read_text())
        self.assertTrue(receipt['signature_verified'])
        self.assertFalse(receipt['production_activation_authorized'])

    def test_signed_verification_failure_does_not_fall_back_to_lab_validation(self):
        with patch.object(deploy.reverify_release,'reverify',side_effect=ValueError('signature failed')):
            with self.assertRaisesRegex(ValueError,'signature failed'):
                deploy.activate(self.layout,self.transaction,self.candidate,self.runtime,self.identity,
                                admission_context=self.signed_context())
        self.assertEqual(self.runtime.stops,0)

    def test_signed_health_failure_restores_the_previous_admission_pointer(self):
        self.symlink_capability()
        for index,had_current in enumerate((False,True)):
            with self.subTest(previous_admission=had_current):
                self.transaction=self.layout.transactions/('pointer-'+str(index));self.transaction.mkdir(mode=0o700)
                self.runtime=FakeRuntime(self.layout);self.runtime.failure='health'
                previous=self.layout.releases/'previous-admission'
                if had_current:
                    previous.mkdir();(self.layout.prefix/'current').symlink_to(previous,target_is_directory=True)
                with patch.object(deploy.reverify_release,'reverify',return_value=self.signed_report()):
                    with self.assertRaisesRegex(RuntimeError,'previous deployment restored'):
                        deploy.activate(self.layout,self.transaction,self.candidate,self.runtime,self.identity,
                                        admission_context=self.signed_context())
                self.assert_restored()
                if had_current:self.assertEqual((self.layout.prefix/'current').resolve(),previous)
                else:self.assertFalse((self.layout.prefix/'current').exists())

    def test_reverification_failure_after_migration_rolls_back_without_moving_sequence_state(self):
        self.symlink_capability()
        context=self.signed_context();context['state'].mkdir();counter=context['state']/'sequence.json';counter.write_text('independent sequence floor')
        with patch.object(deploy.reverify_release,'reverify',side_effect=[self.signed_report(),ValueError('material changed')]):
            with self.assertRaisesRegex(RuntimeError,'previous deployment restored'):
                deploy.activate(self.layout,self.transaction,self.candidate,self.runtime,self.identity,admission_context=context)
        self.assert_restored()
        self.assertFalse((self.layout.prefix/'current').exists())
        self.assertEqual(counter.read_text(),'independent sequence floor')

    def test_admission_locations_cannot_be_rolled_back_with_application_state(self):
        context=self.signed_context()
        deploy.validate_admission_locations(self.layout,context,{})
        for base in (self.layout.state,self.layout.config.parent,self.layout.transactions,self.layout.releases,self.layout.prefix/'bin'):
            with self.subTest(base=base):
                bad={**context,'state':base/'admission-state'}
                with self.assertRaisesRegex(ValueError,'outside managed rollback paths'):
                    deploy.validate_admission_locations(self.layout,bad,{})

    def test_relative_existing_payload_link_is_rejected_before_maintenance(self):
        self.symlink_capability()
        old=self.layout.prefix/'bin';old.rename(self.layout.prefix/'old-bin');old.symlink_to('old-bin',target_is_directory=True)
        with self.assertRaisesRegex(ValueError,'must be absolute'):self.activate()
        self.assertEqual(self.runtime.stops,0)

    @unittest.skipUnless(os.name=='posix','Linux deployment lock')
    def test_simultaneous_activation_is_locked(self):
        with deploy.deployment_lock(self.layout):
            with self.assertRaises(BlockingIOError):
                with deploy.deployment_lock(self.layout):pass


if __name__=='__main__':unittest.main()
