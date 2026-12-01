"""Exercise the actual candidate builder's SBOM step without compiling binaries."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
import uuid


class ReleaseSBOMTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root/'build/security').mkdir(parents=True)
        (self.root/'build/candidate').mkdir(parents=True)
        self.inputs = []
        for ecosystem in ('go','npm'):
            bom = {'bomFormat':'CycloneDX','specVersion':'1.6','version':1,
                   'serialNumber':'urn:uuid:'+str(uuid.uuid4()),
                   'metadata':{'component':{'bom-ref':ecosystem+'-root','type':'application','name':ecosystem}},
                   'components':[{'bom-ref':ecosystem+'-dependency','type':'library','name':'fixture',
                       'version':'1.0','hashes':[{'alg':'SHA-256','content':'a'*64}]}],
                   'dependencies':[{'ref':ecosystem+'-root','dependsOn':[ecosystem+'-dependency']}]}
            self.inputs.append(bom)
            (self.root/f'build/security/{ecosystem}-sbom.json').write_text(json.dumps(bom),encoding='utf-8')
        script=(Path(__file__).resolve().parents[1]/'scripts/build-release-candidate.sh').read_text()
        match=re.search(r"python3 - <<'PY'\n(.*?)\nPY\n",script,re.S)
        self.assertIsNotNone(match,'candidate SBOM step must remain covered by this integration fixture')
        self.program=match[1]

    def run_builder(self):
        return subprocess.run([sys.executable,'-c',self.program],cwd=self.root,capture_output=True,text=True,timeout=15)

    def test_combined_bom_has_its_own_valid_identity_and_preserves_inventory_and_graph(self):
        hashes={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (self.root/'build/security').iterdir()}
        result=self.run_builder()
        self.assertEqual(result.returncode,0,result.stderr)
        bom=json.loads((self.root/'build/candidate/sbom.cdx.json').read_text())
        # The pinned official attest-sbom predicate requires serialNumber in
        # addition to bomFormat/specVersion. Use a real CycloneDX UUID URN.
        self.assertEqual(bom['bomFormat'],'CycloneDX')
        self.assertEqual(bom['specVersion'],'1.6')
        serial=bom['serialNumber']
        self.assertTrue(serial.startswith('urn:uuid:'))
        self.assertEqual(uuid.UUID(serial.removeprefix('urn:uuid:')).version,4)
        self.assertNotIn(serial,[source['serialNumber'] for source in self.inputs])
        self.assertEqual(bom['components'],[item for source in self.inputs for item in [source['metadata']['component'],*source['components']]])
        self.assertEqual(bom['dependencies'],[item for source in self.inputs for item in source['dependencies']])
        self.assertEqual(hashes,{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (self.root/'build/security').iterdir()})

    def test_ambiguous_component_references_fail_instead_of_silently_dropping_inventory(self):
        path=self.root/'build/security/npm-sbom.json'
        bom=json.loads(path.read_text());bom['components'][0]['bom-ref']='go-dependency';path.write_text(json.dumps(bom))
        result=self.run_builder()
        self.assertNotEqual(result.returncode,0)
        self.assertIn('duplicate component references',result.stderr)
        self.assertFalse((self.root/'build/candidate/sbom.cdx.json').exists())


if __name__=='__main__':unittest.main()
