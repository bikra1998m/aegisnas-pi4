#!/usr/bin/env python3
"""Collect public GitHub attestation material without exporting credentials.

Collection is not verification or admission. Install the material through an
administrative channel and independently approve its hashes in a protected policy.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import urllib.request

import release_sequence as sequence
import release_trust

MAX_RESPONSE = 16*1024**2


def decode_json(raw: bytes):
    # Do not use the Windows locale: checkpoint signatures contain an em dash.
    try:
        return json.loads(raw.decode('utf-8-sig'))
    except (ValueError,UnicodeError):
        raise ValueError('verification material is not valid UTF-8 JSON') from None


def encode_bundles(raw: bytes, repository_id: int) -> bytes:
    if len(raw)>MAX_RESPONSE or type(repository_id) is not int or repository_id<=0:
        raise ValueError('invalid attestation response bound or repository ID')
    response=decode_json(raw)
    entries=response.get('attestations') if isinstance(response,dict) else None
    if not isinstance(entries,list) or not 1<=len(entries)<=100:
        raise ValueError('attestation response must contain a bounded nonempty list')
    lines=[]
    for entry in entries:
        if (not isinstance(entry,dict) or type(entry.get('repository_id')) is not int
                or entry['repository_id']!=repository_id):
            raise ValueError('attestation belongs to another repository ID')
        bundle=entry.get('bundle')
        if (not isinstance(bundle,dict) or not isinstance(bundle.get('dsseEnvelope'),dict)
                or not isinstance(bundle.get('verificationMaterial'),dict)):
            raise ValueError('attestation bundle is incomplete')
        # Escape Unicode in the transport file, preserving every decoded value.
        lines.append(json.dumps(bundle,ensure_ascii=True,separators=(',',':'))+'\n')
    encoded=''.join(lines).encode('utf-8')
    if len(encoded)>MAX_RESPONSE:
        raise ValueError('encoded bundle exceeds size limit')
    return encoded


def fetch(url: str) -> bytes:
    request=urllib.request.Request(url,headers={'User-Agent':'AegisNAS-release-material',
        'Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'})
    with urllib.request.urlopen(request,timeout=30) as response:
        raw=response.read(MAX_RESPONSE+1)
    if len(raw)>MAX_RESPONSE:raise ValueError('public response exceeds size limit')
    return raw


def collect(repository: str, repository_id: int, owner_id: int, artifact_sha256: str,
            commit: str, verifier: Path, verifier_sha256: str, output: Path) -> dict:
    if (not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',repository)
            or any(p in ('.','..') for p in repository.split('/'))
            or type(repository_id) is not int or repository_id<=0
            or type(owner_id) is not int or owner_id<=0
            or not release_trust.DIGEST.fullmatch(artifact_sha256)
            or not release_trust.DIGEST.fullmatch(verifier_sha256)
            or not release_trust.COMMIT.fullmatch(commit)):
        raise ValueError('explicit repository identity, artifact, source and verifier digests are required')
    sequence.trusted_path(output.parent)
    output.mkdir(mode=0o700,exist_ok=False)
    started=dt.datetime.now(dt.timezone.utc).isoformat()
    repo_url='https://api.github.com/repos/'+repository
    repo=decode_json(fetch(repo_url))
    if (not isinstance(repo,dict) or repo.get('full_name')!=repository
            or type(repo.get('id')) is not int or repo['id']!=repository_id
            or not isinstance(repo.get('owner'),dict) or type(repo['owner'].get('id')) is not int
            or repo['owner']['id']!=owner_id or repo.get('private') is not False):
        raise ValueError('public repository identity does not match the approved IDs')
    api_url=repo_url+'/attestations/sha256:'+artifact_sha256+'?per_page=100'
    response=fetch(api_url)
    bundle=encode_bundles(response,repository_id)
    (output/'attestations.json').write_bytes(response)
    (output/'bundle.jsonl').write_bytes(bundle)
    with tempfile.TemporaryDirectory(prefix='.root-fetcher-',dir=output) as temporary:
        tool=Path(temporary)/('gh.exe' if os.name=='nt' else 'gh')
        release_trust._freeze(verifier,tool,verifier_sha256,release_trust.LIMITS['verifier'],trusted=True)
        tool.chmod(0o700)
        config=Path(temporary)/'gh-config';config.mkdir(mode=0o700)
        env=dict(os.environ)
        for key in ('GH_TOKEN','GITHUB_TOKEN','GH_ENTERPRISE_TOKEN','GITHUB_ENTERPRISE_TOKEN','GH_DEBUG'):
            env.pop(key,None)
        env.update(GH_CONFIG_DIR=str(config),GH_HOST='github.com',GH_PROMPT_DISABLED='1')
        with (output/'trusted-root.jsonl').open('xb') as stdout,(output/'trusted-root.stderr').open('xb') as stderr:
            result=subprocess.run([str(tool),'attestation','trusted-root'],env=env,stdin=subprocess.DEVNULL,
                                  stdout=stdout,stderr=stderr,timeout=90)
        if result.returncode:raise ValueError('trusted-root collection failed; retained output is not approved material')
    path=output/'trusted-root.jsonl'
    if path.stat().st_size>release_trust.LIMITS['trusted_root']:raise ValueError('trusted roots exceed size limit')
    lines=path.read_bytes().splitlines()
    if not lines or any(not isinstance(decode_json(line),dict) for line in lines):
        raise ValueError('trusted roots are incomplete')
    manifest={'schema_version':1,'status':'collected','signature_verified':False,
        'repository':repository,'repository_id':repository_id,'owner_id':owner_id,
        'source_commit':commit,'artifact_sha256':artifact_sha256,'retrieved_at':started,
        'attestation_api':api_url,'root_fetcher_sha256':verifier_sha256,
        'files':{name:hashlib.sha256((output/name).read_bytes()).hexdigest()
                 for name in ('attestations.json','bundle.jsonl','trusted-root.jsonl')}}
    (output/'verification-material.json').write_text(json.dumps(manifest,indent=2)+'\n',encoding='utf-8')
    for file in output.iterdir():
        if file.is_file():file.chmod(0o600)
    return manifest


def main() -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository',required=True)
    parser.add_argument('--repository-id',required=True,type=int)
    parser.add_argument('--owner-id',required=True,type=int)
    parser.add_argument('--artifact-sha256',required=True)
    parser.add_argument('--commit',required=True)
    parser.add_argument('--verifier',required=True,type=Path)
    parser.add_argument('--verifier-sha256',required=True)
    parser.add_argument('--output',required=True,type=Path)
    args=parser.parse_args()
    manifest=collect(args.repository,args.repository_id,args.owner_id,args.artifact_sha256,args.commit,
                     args.verifier,args.verifier_sha256,args.output.absolute())
    print(json.dumps(manifest,indent=2))
    return 0


if __name__=='__main__':
    try:raise SystemExit(main())
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        raise SystemExit('Verification material collection blocked: '+str(exc)) from None
