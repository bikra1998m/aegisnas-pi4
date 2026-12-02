"""Explicit, digest-pinned offline verification material for release admission.

The protected policy is the trust boundary. Nothing in an archive may choose its
own bundle, trust anchors, verifier, repository identity or material timestamp.
"""
from __future__ import annotations

import datetime as dt
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

import release_sequence as sequence

LIMITS = {'bundle':16*1024**2, 'trusted_root':2*1024**2, 'verifier':100*1024**2}
DIGEST = re.compile(r'[0-9a-f]{64}')
COMMIT = re.compile(r'[0-9a-f]{40}')
PREDICATES = ('https://slsa.dev/provenance/v1', 'https://cyclonedx.org/bom')


def validate_policy(policy: dict, commit: str | None = None, now: dt.datetime | None = None) -> dict:
    profile = policy.get('offline_verification')
    fields = {'schema_version','retrieved_at','source_commit','artifact_sha256',*LIMITS}
    if (not isinstance(profile,dict) or set(profile) != fields
            or type(profile.get('schema_version')) is not int or profile['schema_version'] != 1):
        raise ValueError('unsupported offline verification policy')
    if any(type(policy.get(name)) is not int or policy[name] <= 0 for name in ('repository_id','owner_id')):
        raise ValueError('offline verification requires approved numeric repository and owner IDs')
    source = profile.get('source_commit')
    if (not isinstance(source,str) or not COMMIT.fullmatch(source)
            or not isinstance(policy.get('allowed_commits'),list)
            or source not in policy['allowed_commits'] or (commit is not None and source != commit)):
        raise ValueError('offline material source commit is not authorized')
    if not isinstance(profile.get('artifact_sha256'),str) or not DIGEST.fullmatch(profile['artifact_sha256']):
        raise ValueError('offline material requires an approved artifact digest')
    try:
        retrieved = dt.datetime.fromisoformat(profile['retrieved_at'].replace('Z','+00:00'))
        if retrieved.tzinfo is None: raise ValueError('timezone required')
        age = ((now or dt.datetime.now(dt.timezone.utc))-retrieved).total_seconds()
    except (AttributeError,TypeError,ValueError):
        raise ValueError('offline material timestamp is invalid') from None
    if age < -300 or age > 86400:
        raise ValueError('offline material is future-dated or older than 24 hours')
    for name in LIMITS:
        item = profile[name]
        if (not isinstance(item,dict) or set(item) != {'path','sha256'}
                or not isinstance(item.get('path'),str) or not Path(item['path']).is_absolute()
                or not isinstance(item.get('sha256'),str) or not DIGEST.fullmatch(item['sha256'])):
            raise ValueError('offline material paths and digests must be explicitly approved')
    return profile


def _identity(info):
    # Windows path stat infers executable bits from .exe while fstat does not;
    # its ctime also differs between the two APIs. Content hashes remain mandatory.
    mode=info.st_mode & ~0o111 if os.name=='nt' else info.st_mode
    return (info.st_dev,info.st_ino,mode,info.st_nlink,info.st_size,info.st_mtime_ns,
            info.st_ctime_ns if os.name=='posix' else None)


def _freeze(source: Path, destination: Path, expected: str, limit: int, *, trusted: bool) -> None:
    if trusted: sequence.trusted_path(source)
    before = source.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > limit:
        raise ValueError('verification input must be a bounded regular single-link file')
    flags = os.O_RDONLY | getattr(os,'O_BINARY',0) | getattr(os,'O_NOFOLLOW',0) | getattr(os,'O_NONBLOCK',0)
    size = 0
    digest = hashlib.sha256()
    with os.fdopen(os.open(source,flags),'rb') as src, destination.open('xb') as target:
        if _identity(before) != _identity(os.fstat(src.fileno())):
            raise ValueError('verification input changed before snapshot')
        while block := src.read(1024*1024):
            size += len(block)
            if size > limit: raise ValueError('verification input exceeds its size bound')
            target.write(block);digest.update(block)
        if (_identity(before) != _identity(os.fstat(src.fileno()))
                or _identity(before) != _identity(source.lstat()) or size != before.st_size):
            raise ValueError('verification input changed during snapshot')
    destination.chmod(0o600)
    if digest.hexdigest() != expected:
        raise ValueError('verification input does not match its approved SHA-256')


def _check_identity(output: bytes, policy: dict, commit: str, predicate: str) -> None:
    try:
        # JSON bytes are decoded as UTF-8, independent of the Windows locale.
        results = json.loads(output)
        if not isinstance(results,list) or not results: raise ValueError()
        for item in results:
            result = item['verificationResult']
            certificate = result['signature']['certificate']
            expected = {'sourceRepositoryIdentifier':str(policy['repository_id']),
                'sourceRepositoryOwnerIdentifier':str(policy['owner_id']),
                'sourceRepositoryURI':'https://github.com/'+policy['repository'],
                'sourceRepositoryDigest':commit, 'sourceRepositoryRef':'refs/heads/main',
                'runnerEnvironment':'github-hosted', 'issuer':'https://token.actions.githubusercontent.com',
                'subjectAlternativeName':'https://github.com/'+policy['repository']+'/.github/workflows/release-candidate.yml@refs/heads/main'}
            if any(certificate.get(k) != v for k,v in expected.items()): raise ValueError()
            statement = result['statement']
            if statement.get('predicateType') != predicate: raise ValueError()
            if not any(s.get('digest',{}).get('sha256') == policy['offline_verification']['artifact_sha256']
                       for s in statement.get('subject',[])): raise ValueError()
    except (AttributeError,TypeError,KeyError,ValueError,UnicodeError):
        raise ValueError('verified identity, repository IDs or artifact do not match the offline policy') from None


def verify(artifact: Path, policy: dict, commit: str) -> None:
    policy = copy.deepcopy(policy)
    profile = validate_policy(policy,commit)
    with tempfile.TemporaryDirectory(prefix='aegis-offline-verification-') as temporary:
        work = Path(temporary)
        sequence.trusted_path(work,private=True)
        inputs = {}
        for name,limit in LIMITS.items():
            filename = ('gh.exe' if os.name=='nt' else 'gh') if name=='verifier' else name+'.jsonl'
            target = work/filename
            _freeze(Path(profile[name]['path']),target,profile[name]['sha256'],limit,trusted=True)
            inputs[name]=target
        inputs['verifier'].chmod(0o700)
        candidate = work/'candidate.tar.gz'
        _freeze(artifact,candidate,profile['artifact_sha256'],512*1024**2,trusted=False)
        config = work/'gh-config';config.mkdir(mode=0o700)
        env = dict(os.environ)
        for name in ('GH_TOKEN','GITHUB_TOKEN','GH_ENTERPRISE_TOKEN','GITHUB_ENTERPRISE_TOKEN','GH_DEBUG'):
            env.pop(name,None)
        env.update(GH_CONFIG_DIR=str(config),GH_HOST='github.com',GH_PROMPT_DISABLED='1')
        for index,predicate in enumerate(PREDICATES):
            argv = [str(inputs['verifier']),'attestation','verify',str(candidate),'--repo',policy['repository'],
                    '--signer-workflow',policy['repository']+'/.github/workflows/release-candidate.yml',
                    '--source-ref','refs/heads/main','--source-digest',commit,'--deny-self-hosted-runners',
                    '--predicate-type',predicate,'--bundle',str(inputs['bundle']),
                    '--custom-trusted-root',str(inputs['trusted_root']),'--format','json']
            stdout,stderr = work/f'{index}.stdout',work/f'{index}.stderr'
            with stdout.open('xb') as out, stderr.open('xb') as err:
                result = subprocess.run(argv,env=env,stdin=subprocess.DEVNULL,stdout=out,stderr=err,timeout=120)
            if result.returncode:
                # Never fall back to online verification or accept one predicate.
                raise ValueError('offline cryptographic verification failed for '+predicate)
            if stdout.stat().st_size > 64*1024**2 or stderr.stat().st_size > 4*1024**2:
                raise ValueError('offline verifier output exceeds its size bound')
            _check_identity(stdout.read_bytes(),policy,commit,predicate)
        validate_policy(policy,commit)
