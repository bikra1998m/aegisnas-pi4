#!/usr/bin/env python3
"""Deploy an approved candidate to the standard Ubuntu lab VM.

Optional signed admission reserves the persistent release sequence and creates a
genuine admission receipt. Both modes remain lab-only maintenance transactions;
neither authorizes production activation or resets the admission sequence floor.
"""
from __future__ import annotations

import argparse
from contextlib import closing, contextmanager
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid

import admit_release as admission
import release_security as security
import release_sequence as sequence
import reverify_release

APPS = ('aegis-gateway', 'aegis-radius', 'aegis-portal', 'aegis-session',
        'aegis-policy', 'aegis-admin-api', 'aegis-ai-lite', 'aegis-telemetry')
UNITS = (*APPS, 'freeradius')
CORE = APPS[:6]
MAX_BACKUP_BYTES = 4 * 1024**3
MAX_BACKUP_FILES = 100000
CONFIRM = 'DEPLOY LAB CANDIDATE'


class Layout:
    def __init__(self, root: Path = Path('/')):
        self.root = root.resolve()
        self.prefix = self.root / 'opt/aegisnas'
        self.transactions = self.prefix / '.lab-transactions'
        self.releases = self.prefix / 'releases'
        self.block = self.prefix / '.lab-deployment-incomplete'
        self.config = self.root / 'etc/aegisnas/config.yaml'
        self.state = self.root / 'var/lib/aegisnas'
        self.units = self.root / 'etc/systemd/system'
        self.snapshots = ('var/lib/aegisnas', 'etc/aegisnas', 'etc/default/aegisnas',
                          'etc/freeradius/3.0', 'etc/dnsmasq.d', 'etc/netplan', 'etc/nftables.conf')


def atomic_json(path: Path, value: dict) -> None:
    fd, temporary = tempfile.mkstemp(prefix='.state-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(value, f, indent=2, sort_keys=True)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, path)
        sequence.sync_directory(path.parent)
    finally:
        Path(temporary).unlink(missing_ok=True)


def private_directory(path: Path) -> None:
    path.mkdir(mode=0o700, exist_ok=True)
    sequence.trusted_path(path, private=True)


@contextmanager
def deployment_lock(layout: Layout):
    private_directory(layout.transactions)
    path = layout.transactions / 'deployment.lock'
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        sequence.trusted_path(path, private=True)
        if os.name != 'posix':
            raise ValueError('lab activation requires Linux')
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def tree_manifest(path: Path) -> dict:
    """Bounded inventory without following links; copies must preserve metadata."""
    if not path.exists() and not path.is_symlink():
        return {'missing': True}
    records, pending, size = {}, [path], 0
    base = path if path.is_dir() and not path.is_symlink() else path.parent
    while pending:
        item = pending.pop()
        info = item.lstat()
        name = '.' if item == path else item.relative_to(path).as_posix()
        record = {'mode': stat.S_IMODE(info.st_mode)}
        if os.name == 'posix':
            record.update(uid=info.st_uid, gid=info.st_gid)
        if stat.S_ISLNK(info.st_mode):
            # Debian FreeRADIUS uses relative links within its own config tree.
            if not item.resolve().is_relative_to(base.resolve()):
                raise ValueError('snapshot link escapes its selected tree')
            record.update(kind='link', target=os.readlink(item))
        elif stat.S_ISDIR(info.st_mode):
            record['kind'] = 'directory'
            pending.extend(item.iterdir())
        elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            size += info.st_size
            record.update(kind='file', bytes=info.st_size, sha256=security.digest(item))
        else:
            raise ValueError('snapshot contains a special file or hard link')
        records[name] = record
        if len(records) > MAX_BACKUP_FILES or size > MAX_BACKUP_BYTES:
            raise ValueError('snapshot exceeds the lab backup bounds')
    return {'entries': records, 'bytes': size}


def copy_tree(source: Path, target: Path) -> None:
    if source.is_dir() and not source.is_symlink():
        shutil.copytree(source, target, symlinks=True)
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target, follow_symlinks=False)
    if os.name == 'posix':
        for src in [source, *source.rglob('*')] if source.is_dir() and not source.is_symlink() else [source]:
            dst = target if src == source else target / src.relative_to(source)
            info = src.lstat()
            os.chown(dst, info.st_uid, info.st_gid, follow_symlinks=False)


def payload_manifest(path: Path, layout: Layout) -> dict:
    if path.is_symlink() and not Path(os.readlink(path)).is_absolute():
        raise ValueError('existing lab payload links must be absolute')
    resolved = path.resolve(strict=True)
    if not resolved.is_relative_to(layout.prefix):
        raise ValueError('existing lab payload points outside the installation')
    return tree_manifest(resolved)


class Runtime:
    def __init__(self, transaction: Path):
        self.transaction = transaction
        self.counter = 0
        self.run_id = uuid.uuid4().hex[:12]

    def run(self, argv: list[str], timeout: int = 180) -> bytes:
        self.counter += 1
        # Logs can contain appliance configuration details; the transaction is 0700.
        result = subprocess.run(argv, capture_output=True, timeout=timeout)
        stem = self.transaction / f'command-{self.run_id}-{self.counter:03}'
        stem.with_suffix('.stdout').write_bytes(result.stdout)
        stem.with_suffix('.stderr').write_bytes(result.stderr)
        if result.returncode:
            raise RuntimeError(f'{Path(argv[0]).name} failed; inspect protected transaction logs')
        return result.stdout

    def active(self, unit: str) -> bool:
        return subprocess.run(['systemctl', 'is-active', '--quiet', unit], timeout=20).returncode == 0

    def stop(self) -> None:
        self.run(['systemctl', 'stop', *UNITS], 120)
        if any(self.active(unit) for unit in UNITS):
            raise RuntimeError('a managed writer is still running')

    def start(self, units: list[str]) -> None:
        # The radius broker generates and validates FreeRADIUS configuration.
        # Start its dependency after the broker has had a chance to generate it.
        for unit in units:
            self.run(['systemctl', 'start', unit], 90)

    def health(self, units: list[str]) -> None:
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            try:
                if not all(self.active(unit) for unit in units):
                    raise RuntimeError('managed service is not active')
                for port in (8080, 8081, 8082, 8083, 8085, 8087):
                    with urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=2) as r:
                        if r.status != 200:
                            raise RuntimeError('health endpoint rejected request')
                return
            except (OSError, RuntimeError):
                time.sleep(1)
        raise RuntimeError('candidate did not become healthy within 90 seconds')


def install_interlock(layout: Layout, runtime: Runtime) -> None:
    content = '[Unit]\nConditionPathExists=!' + str(layout.block) + '\n'
    for unit in UNITS:
        parent = layout.units / (unit + '.service.d')
        parent.mkdir(mode=0o755, exist_ok=True)
        sequence.trusted_path(parent)
        target = parent / '40-aegis-lab-deployment.conf'
        if target.exists() or target.is_symlink():
            sequence.trusted_path(target)
            if target.read_text() != content:
                raise ValueError('existing deployment interlock differs')
        else:
            with target.open('x') as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            target.chmod(0o644)
        sequence.sync_directory(parent)
    runtime.run(['systemctl', 'daemon-reload'])


def prepare_candidate(artifact: Path, digest: str, commit: str, repository: str,
                      destination: Path) -> dict:
    if not re.fullmatch(r'[0-9a-f]{64}', digest) or not re.fullmatch(r'[0-9a-f]{40}', commit):
        raise ValueError('independently approved SHA-256 and source commit are required')
    if destination.exists() or destination.is_symlink():
        raise ValueError('candidate destination already exists')
    platform_name = {'x86_64': 'linux-amd64', 'aarch64': 'linux-arm64'}.get(platform.machine())
    if not platform_name:
        raise ValueError('unsupported deployment architecture')
    with tempfile.TemporaryDirectory(prefix='.lab-candidate-', dir=destination.parent) as temporary:
        directory = Path(temporary)
        candidate = directory / 'candidate.tar.gz'
        admission.copy_candidate(artifact, candidate)
        if security.digest(candidate) != digest:
            raise ValueError('candidate does not match independently approved digest')
        stage = directory / 'payload'
        stage.mkdir(mode=0o700)
        admission.extract_checked(candidate, stage)
        result = admission.validate_payload(stage, {'platform':platform_name, 'repository':repository, 'minimum_sequence':1}, commit)
        validate_runtime_payload(stage,platform_name)
        stage.chmod(0o755)
        sequence.sync_payload(stage)
        os.rename(stage, destination)
        sequence.sync_directory(destination.parent)
    return {'artifact_sha256':digest, **result}


def validate_runtime_payload(stage: Path, platform_name: str) -> None:
    host = {'x86_64':'linux-amd64','aarch64':'linux-arm64'}.get(platform.machine())
    if host != platform_name:
        raise ValueError('candidate platform differs from the deployment host')
    for name in ('aegis-admin', *APPS):
        binary = stage/'bin'/name
        if not binary.is_file():raise ValueError('candidate is missing a required binary')
        with binary.open('rb') as stream:header=stream.read(20)
        machine=62 if platform_name=='linux-amd64' else 183
        if header[:6]!=b'\x7fELF\x02\x01' or int.from_bytes(header[18:20],'little')!=machine:
            raise ValueError('candidate executable architecture mismatch')
    if not (stage/'web/admin-ui/dist/index.html').is_file():
        raise ValueError('candidate is missing the admin UI')


def validate_admission_locations(layout: Layout, context: dict, policy: dict) -> None:
    managed=[layout.root/name for name in layout.snapshots]
    managed += [layout.prefix/name for name in ('bin','admin-ui','current','.lab-transactions','releases')]
    paths=[context['policy'],context['state']]
    if 'offline_verification' in policy:
        paths += [policy['offline_verification'][name]['path'] for name in ('bundle','trusted_root','verifier')]
    for value in paths:
        path=Path(os.path.abspath(value))
        if any(path==item or item in path.parents for item in managed):
            raise ValueError('admission policy, trust material and sequence state must be outside managed rollback paths')


def check_candidate(candidate: Path, identity: dict, admission_context: dict | None) -> bool:
    manifest=identity['manifest']
    if admission_context is not None:
        report=reverify_release.reverify(admission_context['artifact'],admission_context['policy'],
            manifest['source_commit'],candidate,admission_context['state'])
        if (report.get('signature_reverified') is not True or report.get('manifest')!=manifest
                or report.get('artifact_sha256')!=identity['artifact_sha256']):
            raise ValueError('signed candidate reverification differs from its admission')
        return True
    current=admission.validate_payload(candidate,{'platform':manifest['platform'],
        'repository':manifest['repository'],'minimum_sequence':manifest['release_sequence']},manifest['source_commit'])
    if current['payload_sha256']!=identity['payload_sha256']:
        raise ValueError('prepared candidate changed before activation')
    return False


def snapshot(layout: Layout, transaction: Path) -> dict:
    backups = transaction / 'snapshots'
    backups.mkdir(mode=0o700)
    inventory = {}
    for name in layout.snapshots:
        source, target = layout.root/name, backups/name
        before = tree_manifest(source)
        if not before.get('missing'):
            target.parent.mkdir(parents=True, exist_ok=True)
            copy_tree(source, target)
            if tree_manifest(source) != before or tree_manifest(target) != before:
                raise ValueError('snapshot source changed or copy differs')
        inventory[name] = before
    sequence.sync_payload(backups)
    return inventory


def validate_snapshots(transaction: Path, inventory: dict, layout: Layout) -> None:
    if set(inventory) != set(layout.snapshots):
        raise ValueError('snapshot path set differs from the supported lab layout')
    for name, expected in inventory.items():
        if tree_manifest(transaction/'snapshots'/name) != expected:
            raise ValueError('rollback snapshot failed integrity validation')


def set_phase(transaction: Path, state: dict, phase: str) -> None:
    state['phase'] = phase
    state['updated_at'] = dt.datetime.now(dt.timezone.utc).isoformat()
    atomic_json(transaction/'transaction.json', state)


def block_startup(layout: Layout, transaction: Path) -> None:
    if layout.block.exists() or layout.block.is_symlink():
        raise ValueError('an incomplete deployment already blocks service startup; recover it first')
    with layout.block.open('x') as stream:
        stream.write(transaction.name+'\n')
        stream.flush()
        os.fsync(stream.fileno())
    layout.block.chmod(0o600)
    sequence.sync_directory(layout.prefix)


def allow_startup(layout: Layout, transaction: Path) -> None:
    sequence.trusted_path(layout.block)
    if layout.block.read_text().strip() != transaction.name:
        raise ValueError('deployment interlock belongs to another transaction')
    layout.block.unlink()
    sequence.sync_directory(layout.prefix)


def rollback(layout: Layout, transaction: Path, runtime: Runtime, state: dict) -> None:
    if not layout.block.exists():
        block_startup(layout, transaction)
    runtime.stop()
    if state.get('snapshots_complete'):
        validate_snapshots(transaction, state['snapshots'], layout)
        if security.digest(transaction/'nft-ruleset.nft') != state['nft_sha256']:
            raise ValueError('network rollback snapshot failed integrity validation')
        for name, expected in state['previous_payload'].items():
            previous = transaction/('previous-'+name)
            selected = previous if previous.exists() or previous.is_symlink() else layout.prefix/name
            if payload_manifest(selected, layout) != expected:
                raise ValueError('previous payload failed rollback integrity validation')
        set_phase(transaction, state, 'restoring')
        failed = transaction/'failed-state'
        failed.mkdir(mode=0o700, exist_ok=True)
        for name in layout.snapshots:
            source, target = transaction/'snapshots'/name, layout.root/name
            saved = failed/name
            # Recovery can be retried after a process exit between either rename.
            if target.exists() or target.is_symlink():
                if saved.exists() or saved.is_symlink():
                    if tree_manifest(target) == state['snapshots'][name]:
                        continue
                    saved = failed/(uuid.uuid4().hex+'-recovery-retry')
                saved.parent.mkdir(parents=True, exist_ok=True)
                os.rename(target, saved)
                sequence.sync_directory(target.parent)
            if not target.exists() and not target.is_symlink() and not state['snapshots'][name].get('missing'):
                temp = target.with_name('.'+target.name+'.lab-restore')
                if temp.exists() or temp.is_symlink():
                    # Retain an interrupted private restore instead of deleting evidence.
                    os.rename(temp, failed/(uuid.uuid4().hex+'-incomplete'))
                copy_tree(source, temp)
                if tree_manifest(temp) != state['snapshots'][name]:
                    raise ValueError('restored snapshot differs')
                sequence.sync_payload(temp) if temp.is_dir() else None
                os.rename(temp, target)
                sequence.sync_directory(target.parent)
        for name in ('bin', 'admin-ui', 'BUILD_COMMIT', 'lab-deployment.json', 'current'):
            previous, target = transaction/('previous-'+name), layout.prefix/name
            if previous.exists() or previous.is_symlink():
                if target.exists() or target.is_symlink():
                    os.rename(target, failed/(name+'-'+uuid.uuid4().hex))
                os.rename(previous, target)
                sequence.sync_directory(layout.prefix)
            elif name == 'lab-deployment.json' and not state.get('previous_lab_receipt', False) and target.exists():
                os.rename(target, failed/(name+'-'+uuid.uuid4().hex))
            elif name == 'current' and not state.get('previous_current', False) and target.is_symlink():
                os.rename(target, failed/(name+'-'+uuid.uuid4().hex))
        runtime.run(['nft', '-c', '-f', str(transaction/'nft-ruleset.nft')])
        runtime.run(['nft', '-f', str(transaction/'nft-ruleset.nft')])
    set_phase(transaction, state, 'starting_previous')
    allow_startup(layout, transaction)
    runtime.start(state['previous_active'])
    runtime.health(state['previous_active'])
    set_phase(transaction, state, 'rolled_back')


def activate(layout: Layout, transaction: Path, candidate: Path, runtime: Runtime,
             identity: dict, *, admission_context: dict | None = None) -> dict:
    # Recheck identity, full checksums and evidence freshness immediately before
    # maintenance; a previously prepared directory is not itself authorization.
    signature_verified=check_candidate(candidate,identity,admission_context)
    current=layout.prefix/'current'
    if current.exists() or current.is_symlink():
        if not current.is_symlink() or not Path(os.readlink(current)).is_absolute() or not current.resolve(strict=True).is_relative_to(layout.releases):
            raise ValueError('current must be absent or an absolute link to a versioned release')
    state = {'schema_version':1, 'scope':'lab-only', 'production_activation_authorized':False,
             'candidate':str(candidate), 'identity':identity,
             'previous_active':[unit for unit in UNITS if runtime.active(unit)],
             'snapshots_complete':False, 'previous_lab_receipt':(layout.prefix/'lab-deployment.json').exists(),
             'previous_payload':{name:payload_manifest(layout.prefix/name, layout) for name in ('bin','admin-ui','BUILD_COMMIT')}}
    state.update(previous_current=current.is_symlink(),signature_verified=signature_verified)
    if not set(CORE).issubset(state['previous_active']):
        raise ValueError('the six existing core lab services must be healthy before activation')
    for name in ('bin', 'admin-ui'):
        if not (layout.prefix/name).is_dir():
            raise ValueError('existing standard lab payload is required')
    sequence.trusted_path(layout.prefix/'BUILD_COMMIT')
    if not re.fullmatch(r'[0-9a-f]{40}', (layout.prefix/'BUILD_COMMIT').read_text().strip()):
        raise ValueError('existing deployment identity is invalid')
    runtime.health(state['previous_active'])
    set_phase(transaction, state, 'prepared')
    install_interlock(layout, runtime)
    # Rehearse with the approved CLI before any service interruption.
    readiness = json.loads(runtime.run([str(candidate/'bin/aegis-admin'), 'upgrade-readiness', '--config', str(layout.config), '--json'], 300))
    if (not readiness.get('config_valid') or not readiness.get('database_exists')
            or not readiness.get('rehearsal', {}).get('ran') or not readiness['rehearsal'].get('succeeded')
            or Path(readiness.get('database_path','')).absolute() != layout.state/'data.db'
            or readiness['rehearsal'].get('result_schema_version') != readiness.get('target_schema_version')):
        raise ValueError('SQLite migration rehearsal or standard database layout failed')
    state['readiness'] = readiness
    block_startup(layout, transaction)
    set_phase(transaction, state, 'quiescing')
    try:
        runtime.stop()
        database = layout.state/'data.db'
        with closing(sqlite3.connect(database, timeout=5, isolation_level=None)) as connection:
            connection.execute('BEGIN EXCLUSIVE')
            try:
                if connection.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
                    raise ValueError('source database integrity check failed')
                state['snapshots'] = snapshot(layout, transaction)
            finally:
                connection.execute('ROLLBACK')
        rules = transaction/'nft-ruleset.nft'
        with rules.open('xb') as stream:
            stream.write(b'flush ruleset\n'+runtime.run(['nft','list','ruleset']))
            stream.flush();os.fsync(stream.fileno())
        state['nft_sha256'] = security.digest(rules)
        state['snapshots_complete'] = True
        set_phase(transaction, state, 'snapshotted')
        for name, replacement in (('bin', candidate/'bin'), ('admin-ui', candidate/'web/admin-ui/dist')):
            os.rename(layout.prefix/name, transaction/('previous-'+name))
            sequence.sync_directory(layout.prefix)
            (layout.prefix/name).symlink_to(replacement, target_is_directory=True)
            sequence.sync_directory(layout.prefix)
        if (layout.prefix/'BUILD_COMMIT').exists():
            os.rename(layout.prefix/'BUILD_COMMIT', transaction/'previous-BUILD_COMMIT')
        if (layout.prefix/'lab-deployment.json').exists():
            sequence.trusted_path(layout.prefix/'lab-deployment.json')
            os.rename(layout.prefix/'lab-deployment.json', transaction/'previous-lab-deployment.json')
        if current.is_symlink():os.rename(current,transaction/'previous-current')
        set_phase(transaction, state, 'migrating')
        runtime.run([str(candidate/'bin/aegis-admin'), 'migrate', '--config', str(layout.config)], 300)
        # Recheck after migration, before the trusted current pointer or services
        # are exposed. Failure restores application state without resetting the
        # independently persisted admission sequence reservation.
        signature_verified=check_candidate(candidate,identity,admission_context)
        if signature_verified:
            current.symlink_to(candidate,target_is_directory=True)
            sequence.sync_directory(layout.prefix)
        atomic_json(layout.prefix/'lab-deployment.json', {'schema_version':1,'scope':'lab-only',
            'source_commit':identity['manifest']['source_commit'],'artifact_sha256':identity['artifact_sha256'],
            'signature_verified':signature_verified,'production_activation_authorized':False,'transaction':transaction.name})
        commit = layout.prefix/'BUILD_COMMIT'
        with commit.open('x') as stream:
            stream.write(identity['manifest']['source_commit']+'\n');stream.flush();os.fsync(stream.fileno())
        set_phase(transaction, state, 'starting_candidate')
        allow_startup(layout, transaction)
        runtime.start(state['previous_active'])
        runtime.health(state['previous_active'])
        set_phase(transaction, state, 'active')
        return state
    except Exception as exc:
        state['activation_error'] = {'type':type(exc).__name__, 'message':str(exc)}
        try:
            rollback(layout, transaction, runtime, state)
        except Exception as recovery_error:
            state['recovery_error'] = {'type':type(recovery_error).__name__, 'message':str(recovery_error)}
            if not layout.block.exists():
                block_startup(layout, transaction)
            set_phase(transaction, state, 'recovery_required')
            raise RuntimeError('activation and automatic recovery failed; services are interlocked, inspect protected journal') from None
        raise RuntimeError('activation failed; previous deployment restored; inspect protected journal') from None


def validate_layout(layout: Layout, recovering: bool = False) -> None:
    sequence.trusted_path(layout.prefix)
    # A killed restore may have moved the live directories aside. Their stable
    # parents and protected journal must permit recovery of the missing paths.
    sequence.trusted_path(layout.config.parent.parent if recovering else layout.config)
    sequence.trusted_path(layout.state.parent if recovering else layout.state)
    for name in layout.snapshots:
        path = layout.root/name
        if path.is_symlink():
            raise ValueError('selected snapshot roots must not be symbolic links')
        selected = path if path.exists() else path.parent
        if selected.stat().st_dev != layout.prefix.stat().st_dev:
            raise ValueError('lab rollback currently requires one local filesystem')


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact', type=Path)
    parser.add_argument('--expected-sha256')
    parser.add_argument('--commit')
    parser.add_argument('--repository', default='bikra1998m/aegisnas-pi4')
    parser.add_argument('--confirm', required=True)
    parser.add_argument('--recover', type=Path)
    parser.add_argument('--admission-policy', type=Path)
    parser.add_argument('--admission-state', type=Path)
    args = parser.parse_args()
    if bool(args.admission_policy)!=bool(args.admission_state):
        parser.error('signed activation requires both admission policy and persistent state')
    if args.recover and any((args.artifact,args.commit,args.expected_sha256,args.admission_policy,args.admission_state)):
        parser.error('recovery cannot be combined with candidate activation arguments')
    if sys.platform != 'linux' or os.geteuid() != 0 or args.confirm != CONFIRM:
        parser.error('Linux root and the exact lab-deployment confirmation are required')
    os.umask(0o077)
    layout = Layout()
    validate_layout(layout, recovering=bool(args.recover))
    with deployment_lock(layout):
        if args.recover:
            transaction = args.recover.absolute()
            if transaction.parent != layout.transactions:
                raise ValueError('recovery journal must belong to this installation')
            sequence.trusted_path(transaction, private=True)
            sequence.trusted_path(transaction/'transaction.json', private=True)
            if (transaction/'transaction.json').stat().st_size > 64*1024**2:
                raise ValueError('recovery journal exceeds size limit')
            state = security.read_json(transaction/'transaction.json')
            if state.get('schema_version') != 1 or state.get('scope') != 'lab-only' or state.get('phase') in ('active','rolled_back'):
                raise ValueError('journal does not describe an interrupted lab deployment')
            if not isinstance(state.get('previous_active'),list) or not set(state['previous_active']).issubset(UNITS):
                raise ValueError('invalid recovery service set')
            rollback(layout, transaction, Runtime(transaction), state)
        else:
            if not args.artifact or not args.commit or not args.expected_sha256:
                parser.error('artifact, expected digest and exact commit are required')
            if layout.block.exists():
                raise ValueError('recover the incomplete deployment first')
            transaction = layout.transactions/(dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:8])
            private_directory(transaction)
            layout.releases.mkdir(mode=0o755, exist_ok=True)
            sequence.trusted_path(layout.releases)
            candidate = layout.releases/(('signed-' if args.admission_policy else 'lab-')+args.commit+'-'+transaction.name)
            context=None
            if args.admission_policy:
                context={'artifact':args.artifact.absolute(),'policy':args.admission_policy.absolute(),'state':args.admission_state.absolute()}
                policy=admission.load_policy(context['policy'],args.commit)
                if policy['repository']!=args.repository:raise ValueError('admission repository mismatch')
                validate_admission_locations(layout,context,policy)
                identity=admission.admit(args.artifact,context['policy'],args.commit,candidate,context['state'],expected_sha256=args.expected_sha256)
                validate_runtime_payload(candidate,identity['manifest']['platform'])
            else:
                identity = prepare_candidate(args.artifact, args.expected_sha256, args.commit, args.repository, candidate)
            required = sum(tree_manifest(layout.root/name).get('bytes',0) for name in layout.snapshots)
            if required > MAX_BACKUP_BYTES or shutil.disk_usage(layout.prefix).free < 3*required+1024**3:
                raise ValueError('insufficient bounded recovery space')
            state = activate(layout, transaction, candidate, Runtime(transaction), identity,admission_context=context)
        print(json.dumps({'phase':state['phase'],'transaction':str(transaction),'production_activation_authorized':False}))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
