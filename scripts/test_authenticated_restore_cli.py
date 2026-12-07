#!/usr/bin/env python3
"""Exercise authenticated offline restore only on a new disposable SQLite fixture."""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--admin-bin', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--config-template', type=Path, default=Path(__file__).resolve().parents[1] / 'configs/config.example.yaml')
    args = parser.parse_args()
    output = args.output.absolute(); output.mkdir(mode=0o700, parents=True, exist_ok=False)
    state = output / 'state'; state.mkdir(mode=0o700)
    template = args.config_template.read_text(encoding='utf-8').replace('/var/lib/aegisnas', state.as_posix())
    config = state / 'config.yaml'; config.write_text(template, encoding='utf-8'); config.chmod(0o600)
    database = state / 'data.db'
    admin = str(args.admin_bin.resolve(strict=True))
    env = {k:v for k,v in os.environ.items() if not k.startswith('AEGIS_')}
    # Synthetic reference values stay inside the test process environment.
    synthetic = secrets.token_hex(24)
    for name in re.findall(r'env:([A-Z][A-Z0-9_]+)', template): env[name] = synthetic
    for name in re.findall(r'^\s*[a-z_]+_env:\s*["\x27]?([A-Z][A-Z0-9_]+)', template, re.M): env[name] = synthetic
    checks = []; started = time.monotonic()
    result = {'status':'FAIL','checks':checks,'scope':'Real CLI on disposable SQLite/config only; no deployed data or services, production activation or physical power-loss certification.'}
    key = state / 'recovery.key'; wrong_key = state / 'wrong.key'
    for path in (key,wrong_key): path.write_bytes(secrets.token_bytes(32)); path.chmod(0o600)
    def check(name, passed):
        checks.append({'check':name,'status':'PASS' if passed else 'FAIL'})
        if not passed: raise RuntimeError(name)
    def command(name,argv,success=True,command_env=None):
        proc = subprocess.run([admin,*argv],env=command_env or env,capture_output=True,timeout=180)
        assert synthetic.encode() not in proc.stdout+proc.stderr
        (output/(name+'.stdout')).write_bytes(proc.stdout); (output/(name+'.stderr')).write_bytes(proc.stderr)
        check(name,(proc.returncode==0)==success)
        return proc
    def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()
    try:
        command('migrate',['migrate','--config',str(config)])
        with closing(sqlite3.connect(database)) as db, db:
            db.execute('CREATE TABLE restore_fixture(id INTEGER PRIMARY KEY,value TEXT)')
            db.execute("INSERT INTO restore_fixture VALUES(1,'approved snapshot value')")
        archive = output/'snapshot.sealed'
        receipt = json.loads(command('create',['create-sealed-upgrade-rollback-package','--config',str(config),'--key-file',str(key),'--recovery-context','isolated/offline-restore','--output',str(archive)]).stdout)
        with closing(sqlite3.connect(database)) as db, db: db.execute("UPDATE restore_fixture SET value='newer current value'")
        before = {p:digest(p) for p in (config,database)}
        def unchanged(name): check(name,all(digest(p)==value for p,value in before.items()))
        arguments=['restore-sealed-upgrade-rollback-package','--config',str(config),'--input',str(archive),'--key-file',str(key),'--recovery-context','isolated/offline-restore','--expected-sha256',receipt['sealed_sha256'],'--confirm','RESTORE AUTHENTICATED SQLITE OFFLINE']
        for label,flag,value in [('wrong-key','--key-file',str(wrong_key)),('wrong-context','--recovery-context','other/appliance'),('wrong-digest','--expected-sha256','0'*64),('wrong-confirmation','--confirm','yes')]:
            modified=list(arguments);modified[modified.index(flag)+1]=value
            command(label,modified,False);unchanged(label+'-preserved-files')
        changed=bytearray(archive.read_bytes());changed[-1]^=1
        altered=output/'altered.sealed';altered.write_bytes(changed)
        modified=list(arguments);modified[modified.index('--input')+1]=str(altered);modified[modified.index('--expected-sha256')+1]=digest(altered)
        command('tampered-even-with-matching-digest',modified,False);unchanged('tamper-preserved-files')
        for suffix in ('-wal','-shm','-journal'):
            sidecar=Path(str(database)+suffix);check('sidecar-absent-before-fixture'+suffix,not sidecar.exists())
            sidecar.write_bytes(b'preserve sidecar')
            try:
                command('reject-sidecar'+suffix,arguments,False);unchanged('sidecar-preserved-files'+suffix)
                check('sidecar-not-deleted'+suffix,sidecar.read_bytes()==b'preserve sidecar')
            finally: sidecar.unlink()  # Only the synthetic file created immediately above.
        missing_env=dict(env);missing_env.pop('AEGIS_SECRET_RADIUS_SHARED',None)
        command('missing-external-reference',arguments,False,missing_env);unchanged('missing-reference-preserved-files')
        command('legacy-live-command-disabled',['restore-upgrade-rollback-package','--config',str(config),'--input',str(archive)],False)
        unchanged('legacy-live-rejection-preserved-files')
        restored=json.loads(command('restore-authenticated-offline',arguments).stdout)
        check('authenticated-digest-recorded',restored['receipt']['sealed_sha256']==receipt['sealed_sha256'])
        check('offline-result-not-production-activation',restored['status']=='restored_offline' and restored['production_activation_authorized'] is False)
        with closing(sqlite3.connect(database)) as db, db:
            check('approved-data-restored',db.execute('SELECT value FROM restore_fixture').fetchone()==('approved snapshot value',))
            check('restored-integrity',db.execute('PRAGMA integrity_check').fetchone()==('ok',))
        check('configuration-preserved',digest(config)==before[config])
        safety=list(state.glob('.aegis-restore-before-*'));check('two-safety-copies-retained',len(safety)==2)
        check('private-staging-removed',not list(state.glob('.aegis-authenticated-restore-*')))
        if os.name=='posix':check('restored-and-safety-files-private',all(path.stat().st_mode&0o077==0 for path in (config,database,*safety)))
        else:checks.append({'check':'Linux ownership/permission enforcement','status':'SKIPPED','reason':'Windows ACLs are not certified'})
        result['status']='PASS'
    except Exception as exc: result['error']=str(exc)
    finally:
        key.unlink(missing_ok=True);wrong_key.unlink(missing_ok=True)
        result['seconds']=time.monotonic()-started
        result['counts']={value:sum(c['status']==value for c in checks) for value in ('PASS','FAIL','SKIPPED')}
        (output/'result.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(result,indent=2))
    return 0 if result['status']=='PASS' else 1


if __name__=='__main__':raise SystemExit(main())
