import copy
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch

import admit_release as admission
import export_release_trust as exporter
import release_security as security
import release_trust as trust


class OfflineTrustTests(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name);self.artifact=self.root/'candidate.tar.gz';self.artifact.write_bytes(b'approved fixture artifact')
        self.commit='a'*40
        self.policy={'schema_version':1,'repository':'owner/repo','repository_id':123,'owner_id':456,
                     'platform':'linux-amd64','minimum_sequence':1,'allowed_commits':[self.commit]}
        profile={'schema_version':1,'retrieved_at':dt.datetime.now(dt.timezone.utc).isoformat(),
                 'source_commit':self.commit,'artifact_sha256':hashlib.sha256(self.artifact.read_bytes()).hexdigest()}
        for name in trust.LIMITS:
            path=self.root/(name+'.data');path.write_bytes((name+' fixture').encode());path.chmod(0o600)
            profile[name]={'path':str(path),'sha256':hashlib.sha256(path.read_bytes()).hexdigest()}
        self.policy['offline_verification']=profile
        self.calls=[]

    def result(self,predicate):
        certificate={'sourceRepositoryIdentifier':'123','sourceRepositoryOwnerIdentifier':'456',
            'sourceRepositoryURI':'https://github.com/owner/repo','sourceRepositoryDigest':self.commit,
            'sourceRepositoryRef':'refs/heads/main','runnerEnvironment':'github-hosted',
            'issuer':'https://token.actions.githubusercontent.com',
            'subjectAlternativeName':'https://github.com/owner/repo/.github/workflows/release-candidate.yml@refs/heads/main'}
        return [{'verificationResult':{'signature':{'certificate':certificate},
            'statement':{'predicateType':predicate,'subject':[{'digest':{'sha256':self.policy['offline_verification']['artifact_sha256']}}]}}}]

    def verifier(self,argv,**kwargs):
        self.calls.append((argv,kwargs))
        self.assertNotIn('GH_TOKEN',kwargs['env'])
        self.assertNotIn('GITHUB_TOKEN',kwargs['env'])
        self.assertEqual(kwargs['env']['GH_HOST'],'github.com')
        self.assertTrue(Path(kwargs['env']['GH_CONFIG_DIR']).is_dir())
        self.assertIn('--deny-self-hosted-runners',argv)
        self.assertEqual(argv[argv.index('--source-ref')+1],'refs/heads/main')
        self.assertEqual(argv[argv.index('--source-digest')+1],self.commit)
        self.assertNotEqual(argv[0],self.policy['offline_verification']['verifier']['path'])
        for flag,material in [('--bundle','bundle'),('--custom-trusted-root','trusted_root')]:
            path=Path(argv[argv.index(flag)+1]);self.assertTrue(path.is_file())
            self.assertNotEqual(str(path),self.policy['offline_verification'][material]['path'])
        predicate=argv[argv.index('--predicate-type')+1]
        kwargs['stdout'].write(json.dumps(self.result(predicate)).encode())
        return types.SimpleNamespace(returncode=0)

    def test_both_predicates_are_checked_on_private_copies_without_credentials(self):
        with patch.dict(os.environ,{'GH_TOKEN':'fixture-private-token','GITHUB_TOKEN':'fixture-other-token'}),patch.object(trust.subprocess,'run',side_effect=self.verifier):
            security.verify_artifact(self.artifact,'owner/repo',self.commit,offline_policy=self.policy)
        self.assertEqual(len(self.calls),2)
        self.assertEqual([a[a.index('--predicate-type')+1] for a,_ in self.calls],list(trust.PREDICATES))
        self.assertTrue(all(not Path(a[0]).exists() for a,_ in self.calls))

    def test_policy_load_requires_explicit_stable_repository_ids(self):
        path=self.root/'policy.json';path.write_text(json.dumps(self.policy));path.chmod(0o600)
        self.assertEqual(admission.load_policy(path,self.commit)['repository_id'],123)
        for field in ('repository_id','owner_id'):
            for value in (None,True,0,'123',1.5):
                with self.subTest(field=field,value=value):
                    policy=copy.deepcopy(self.policy);policy[field]=value;path.write_text(json.dumps(policy))
                    with self.assertRaises(ValueError):admission.load_policy(path,self.commit)

    def test_executable_suffix_does_not_create_a_false_windows_file_change(self):
        old=Path(self.policy['offline_verification']['verifier']['path']);path=self.root/'verifier.exe'
        path.write_bytes(old.read_bytes());path.chmod(0o600)
        self.policy['offline_verification']['verifier']['path']=str(path)
        with patch.object(trust.subprocess,'run',side_effect=self.verifier):
            trust.verify(self.artifact,self.policy,self.commit)
        self.assertEqual(len(self.calls),2)

    def test_stale_future_naive_and_invalid_timestamps_fail(self):
        now=dt.datetime.now(dt.timezone.utc)
        for value in ((now-dt.timedelta(days=2)).isoformat(),(now+dt.timedelta(hours=1)).isoformat(),
                      '2026-12-02T12:00:00','invalid',True):
            with self.subTest(value=value):
                policy=copy.deepcopy(self.policy);policy['offline_verification']['retrieved_at']=value
                with self.assertRaises(ValueError):trust.validate_policy(policy,self.commit,now)

    def test_material_schema_and_source_are_not_coerced(self):
        for value in (True,'1',1.0,None):
            policy=copy.deepcopy(self.policy);policy['offline_verification']['schema_version']=value
            with self.assertRaises(ValueError):trust.validate_policy(policy,self.commit)
        policy=copy.deepcopy(self.policy);policy['offline_verification']['source_commit']='b'*40
        with self.assertRaises(ValueError):trust.validate_policy(policy,self.commit)

    def test_changed_material_or_artifact_never_invokes_verifier(self):
        for name in ('bundle','trusted_root','verifier','artifact'):
            with self.subTest(name=name):
                path=self.artifact if name=='artifact' else Path(self.policy['offline_verification'][name]['path'])
                original=path.read_bytes();path.write_bytes(b'altered')
                with patch.object(trust.subprocess,'run') as run:
                    with self.assertRaisesRegex(ValueError,'SHA-256'):trust.verify(self.artifact,self.policy,self.commit)
                    run.assert_not_called()
                path.write_bytes(original)

    def test_failed_second_predicate_does_not_fall_back_online(self):
        def run(argv,**kwargs):
            if argv[argv.index('--predicate-type')+1]==trust.PREDICATES[1]:return types.SimpleNamespace(returncode=1)
            return self.verifier(argv,**kwargs)
        with patch.object(trust.subprocess,'run',side_effect=run) as call,patch.object(security.shutil,'which') as online:
            with self.assertRaisesRegex(ValueError,'cryptographic verification failed'):
                security.verify_artifact(self.artifact,'owner/repo',self.commit,offline_policy=self.policy)
            self.assertEqual(call.call_count,2);online.assert_not_called()

    def test_verified_identity_and_subject_are_checked_in_addition_to_exit_code(self):
        for field in ('sourceRepositoryIdentifier','sourceRepositoryOwnerIdentifier','sourceRepositoryRef',
                      'sourceRepositoryDigest','runnerEnvironment','subjectAlternativeName','issuer'):
            value=self.result(trust.PREDICATES[0]);value[0]['verificationResult']['signature']['certificate'][field]='wrong'
            with self.subTest(field=field),self.assertRaises(ValueError):
                trust._check_identity(json.dumps(value).encode(),self.policy,self.commit,trust.PREDICATES[0])
        value=self.result(trust.PREDICATES[0]);value[0]['verificationResult']['statement']['subject'][0]['digest']['sha256']='b'*64
        with self.assertRaises(ValueError):trust._check_identity(json.dumps(value).encode(),self.policy,self.commit,trust.PREDICATES[0])
        for value in (b'[]',b'null',b'{}',b'[null]',b'not json'):
            with self.assertRaises(ValueError):trust._check_identity(value,self.policy,self.commit,trust.PREDICATES[0])

    def test_policy_repository_cannot_be_replaced_by_material(self):
        with self.assertRaisesRegex(ValueError,'repository mismatch'):
            security.verify_artifact(self.artifact,'other/repo',self.commit,offline_policy=self.policy)

    def test_source_change_before_snapshot_is_detected(self):
        source=Path(self.policy['offline_verification']['bundle']['path']);open_file=trust.os.open
        def changed(path,*args,**kwargs):
            descriptor=open_file(path,*args,**kwargs)
            if Path(path)==source:source.write_bytes(b'replaced input')
            return descriptor
        with patch.object(trust.os,'open',side_effect=changed),patch.object(trust.subprocess,'run') as run:
            with self.assertRaises(ValueError):trust.verify(self.artifact,self.policy,self.commit)
            run.assert_not_called()

    @unittest.skipUnless(os.name=='posix','Linux permission boundary')
    def test_writable_trust_file_is_rejected(self):
        source=Path(self.policy['offline_verification']['bundle']['path']);source.chmod(0o666)
        with self.assertRaisesRegex(ValueError,'unsafe ownership or permissions'):
            trust.verify(self.artifact,self.policy,self.commit)

    def test_linked_material_is_rejected(self):
        source=Path(self.policy['offline_verification']['bundle']['path']);link=self.root/'linked'
        try:os.link(source,link)
        except OSError:self.skipTest('hard links unavailable')
        with self.assertRaises(ValueError):trust.verify(self.artifact,self.policy,self.commit)


class MaterialEncodingTests(unittest.TestCase):
    def response(self):
        return {'attestations':[{'repository_id':123,'bundle':{'dsseEnvelope':{},
            'verificationMaterial':{'checkpoint':'origin\n\n\u2014 signed note\n','label':'caf\u00e9'}}}]}

    def test_utf8_checkpoint_and_other_unicode_are_preserved_across_locales(self):
        response=self.response();raw=json.dumps(response,ensure_ascii=False).encode('utf-8')
        encoded=exporter.encode_bundles(raw,123)
        self.assertTrue(encoded.isascii())
        self.assertEqual(json.loads(encoded),response['attestations'][0]['bundle'])
        self.assertIn('—',json.loads(encoded)['verificationMaterial']['checkpoint'])

    def test_legacy_code_page_bytes_are_rejected_instead_of_silently_replaced(self):
        raw=json.dumps(self.response(),ensure_ascii=False).encode('cp1252')
        with self.assertRaisesRegex(ValueError,'UTF-8'):exporter.encode_bundles(raw,123)

    def test_wrong_repository_id_and_empty_responses_are_rejected(self):
        for value in (456,True,'123'):
            data=self.response();data['attestations'][0]['repository_id']=value
            with self.assertRaises(ValueError):exporter.encode_bundles(json.dumps(data).encode(),123)
        for value in ({'attestations':[]},{'attestations':None},[],{}):
            with self.assertRaises(ValueError):exporter.encode_bundles(json.dumps(value).encode(),123)


if __name__=='__main__':unittest.main()
