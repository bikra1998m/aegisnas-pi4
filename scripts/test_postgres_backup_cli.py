#!/usr/bin/env python3
"""Real encrypted backup/staging/restore fixture in a disposable PostgreSQL cluster.

Requires AEGIS_TEST_POSTGRES_DSN with CREATE DATABASE/ROLE privileges. Creates new,
randomly named databases and one restricted role; never restores into an existing
database. Retains private state for diagnosis. Publish only result.json and the
top-level command logs, never state/, passwords, certificates, dumps or backups.
Optional TLS arguments add real verify-full, wrong-root and hostname tests.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
import urllib.parse
import uuid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--admin-bin', type=Path, required=True)
    parser.add_argument('--pg-bin', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--config-template', type=Path, default=Path(__file__).resolve().parents[1] / 'configs/config.example.yaml')
    parser.add_argument('--tls-ca', type=Path)
    parser.add_argument('--tls-wrong-ca', type=Path)
    args = parser.parse_args()
    base = urllib.parse.urlsplit(os.environ['AEGIS_TEST_POSTGRES_DSN'])
    assert base.scheme in ('postgres', 'postgresql') and base.hostname and base.username
    out = args.output.resolve()
    out.mkdir(parents=True, mode=0o700, exist_ok=False)
    state = out / 'state'; state.mkdir(mode=0o700)
    suffix = uuid.uuid4().hex[:16]
    source_db, target_db, role = ('aegis_backup_source_' + suffix, 'aegis_backup_target_' + suffix, 'aegis_backup_role_' + suffix)
    password = 'fixture :\\\'"@$+% ' + uuid.uuid4().hex
    admin = str(args.admin_bin.resolve(strict=True)); pg = args.pg_bin.resolve(strict=True)
    exe = '.exe' if os.name == 'nt' else ''
    tools = {name: str(pg / (name + exe)) for name in ('psql', 'pg_dump', 'pg_restore')}
    base_env = {k: v for k, v in os.environ.items() if not k.upper().startswith('PG')}
    checks, started = [], time.monotonic()
    result = {'status': 'FAIL', 'scope': 'New disposable databases and restricted role; actual CLI/pg_dump/pg_restore; no deployed service changes', 'checks': checks, 'tls_tested': bool(args.tls_ca)}
    backup_proc = holder = None
    secrets = [password.encode(), urllib.parse.quote(password, safe='').encode(), os.environ['AEGIS_TEST_POSTGRES_DSN'].encode()]

    def check(name, value):
        checks.append({'check': name, 'status': 'PASS' if value else 'FAIL'})
        if not value: raise RuntimeError(name)

    def uri(database, user=None, secret=None, host=None, extra=None):
        host = host or base.hostname
        authority = ('[' + host + ']' if ':' in host else host) + ':' + str(base.port or 5432)
        user = user or urllib.parse.unquote(base.username)
        secret = urllib.parse.unquote(base.password or '') if secret is None else secret
        query = {'sslmode': 'disable'}
        if args.tls_ca: query['sslrootcert'] = str(args.tls_ca.resolve(strict=True))
        query.update(extra or {})
        return 'postgres://' + urllib.parse.quote(user, safe='') + ':' + urllib.parse.quote(secret, safe='') + '@' + authority + '/' + database + '?' + urllib.parse.urlencode(query, quote_via=urllib.parse.quote)

    source_uri = uri(source_db, role, password)
    config = state / 'source.yaml'
    text = args.config_template.read_text(encoding='utf-8').replace('/var/lib/aegisnas', state.as_posix())
    text = text.replace('backend: sqlite', 'backend: postgres', 1).replace('# dsn_ref: "env:AEGIS_SECRET_POSTGRES_DSN"', 'dsn_ref: "env:AEGIS_TEST_POSTGRES_DSN"', 1)
    text = text.replace('# sslmode: verify-full', 'sslmode: ' + ('verify-full' if args.tls_ca else 'disable'), 1)
    if not args.tls_ca: text = text.replace('allow_unsafe_postgresql_sslmode: false', 'allow_unsafe_postgresql_sslmode: true', 1)
    config.write_text(text, encoding='utf-8'); config.chmod(0o600)
    key = state / 'key'; key.write_bytes(os.urandom(32)); key.chmod(0o600)
    wrong_key = state / 'wrong-key'; wrong_key.write_bytes(os.urandom(32)); wrong_key.chmod(0o600)

    def pg_env(dsn):
        u = urllib.parse.urlsplit(dsn)
        escape = lambda value: value.replace('\\', '\\\\').replace(':', '\\:')
        passfile = state / ('client-' + hashlib.sha256(dsn.encode()).hexdigest()[:12] + '.pgpass')
        line = ':'.join(escape(s) for s in (u.hostname, str(u.port or 5432), u.path[1:], urllib.parse.unquote(u.username), urllib.parse.unquote(u.password or ''))) + '\n'
        passfile.write_text(line, encoding='utf-8'); passfile.chmod(0o600)
        env = {**base_env, 'PGHOST': u.hostname, 'PGPORT': str(u.port or 5432), 'PGUSER': urllib.parse.unquote(u.username), 'PGDATABASE': u.path[1:], 'PGPASSFILE': str(passfile), 'PGSSLMODE': 'verify-full' if args.tls_ca else 'disable', 'PGOPTIONS': '-c TimeZone=UTC', 'PGCONNECT_TIMEOUT': '10'}
        if args.tls_ca: env['PGSSLROOTCERT'] = str(args.tls_ca.resolve(strict=True))
        return env

    def sql(statement, dsn=None):
        proc = subprocess.run([tools['psql'], '-X', '-q', '-A', '-t', '-v', 'ON_ERROR_STOP=1'], input=statement.encode(), capture_output=True, env=pg_env(dsn or os.environ['AEGIS_TEST_POSTGRES_DSN']), timeout=60)
        if proc.returncode: raise RuntimeError('fixture SQL failed; sensitive diagnostics suppressed')
        return proc.stdout.decode('utf-8').strip()

    def quote(value): return "'" + value.replace("'", "''") + "'"

    def command(name, arguments, success=True, dsn=source_uri):
        start = time.monotonic()
        proc = subprocess.run([admin, *arguments], capture_output=True, env={**base_env, 'AEGIS_TEST_POSTGRES_DSN': dsn}, cwd=state, timeout=240)
        save_command(name, proc.stdout, proc.stderr, proc.returncode, success, time.monotonic() - start)
        return proc

    def save_command(name, stdout, stderr, code, success, elapsed):
        assert not any(secret and secret in stdout + stderr for secret in secrets), 'credential appeared in CLI diagnostics'
        (out / (name + '.stdout')).write_bytes(stdout); (out / (name + '.stderr')).write_bytes(stderr)
        passed = code == 0 if success else code != 0
        checks.append({'check': name, 'status': 'PASS' if passed else 'FAIL', 'exit_code': code, 'seconds': elapsed})
        if not passed: raise RuntimeError(name)

    def inventory(dsn):
        tables = json.loads(sql("SELECT COALESCE(json_agg(json_build_object('schema',n.nspname,'name',c.relname) ORDER BY n.nspname,c.relname),'[]') FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind='r' AND n.nspname !~ '^pg_' AND n.nspname<>'information_schema';", dsn))
        statements = []
        for table in tables:
            ident = '.'.join('"' + table[x].replace('"', '""') + '"' for x in ('schema', 'name'))
            name = table['schema'] + '.' + table['name']
            statements.append("SELECT json_build_object('name'," + quote(name) + ",'rows',count(*),'data',COALESCE(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text),'[]')::text) FROM ONLY " + ident + ' t;')
        # One psql process avoids hundreds of client startups, especially on
        # Windows. Hash PostgreSQL's exact JSON text without converting numeric
        # values through Python floats, preserving large counters/precision.
        records = [json.loads(line) for line in sql('\n'.join(statements), dsn).splitlines()]
        assert len(records) == len(tables)
        return {x['name']: {'rows': x['rows'], 'sha256': hashlib.sha256(x['data'].encode()).hexdigest()} for x in records}

    try:
        # These names are generated here. Existing databases/roles are never
        # dropped, cleaned or selected as restore destinations.
        sql('CREATE ROLE ' + role + ' LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD ' + quote(password) + ';')
        sql('CREATE DATABASE ' + source_db + ' OWNER ' + role + ' TEMPLATE template0;')
        sql('CREATE DATABASE ' + target_db + ' OWNER ' + role + ' TEMPLATE template0;')
        target_uri = uri(target_db, role, password)
        check('restricted-export-role', sql('SELECT NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole FROM pg_roles WHERE rolname=' + quote(role)) == 't')
        command('migrate-private-source', ['migrate', '--config', str(config)])
        sql("INSERT INTO public.roles(id,name,priority) VALUES(600,'sealed-backup-role',1099511627776),(800,'deleted-high-water',0); DELETE FROM public.roles WHERE id=800; SELECT setval(pg_get_serial_sequence('public.roles','id'),800,true); INSERT INTO public.local_users(username,password_hash,role) VALUES('backup-fixture','fixture-sensitive-value','sealed-backup-role'); CREATE SCHEMA pgfixture; CREATE TABLE pgfixture.payload(id bigint PRIMARY KEY, data bytea, note text); INSERT INTO pgfixture.payload VALUES(1,decode('0001ffab','hex'),'fixture-metadata'); SELECT lo_from_bytea(777,decode('0001ffab','hex'));", source_uri)
        before = inventory(source_uri)
        check('populated-application-and-extra-schema', len(before) == 182 and before['public.roles']['rows'] >= 1 and before['pgfixture.payload']['rows'] == 1)
        config_hash = hashlib.sha256(config.read_bytes()).hexdigest()
        sealed = state / 'backup.aegis-pg'; stage = state / 'staged'; context = 'fixture/' + suffix
        create = ['create-sealed-postgres-backup', '--config', str(config), '--pg-dump', tools['pg_dump'], '--key-file', str(key), '--recovery-context', context, '--output', str(sealed)]
        # Hold a table lock until the backup's repeatable-read snapshot exists.
        # Commit a row before pg_dump runs, then prove that both the manifest and
        # the restored data use the older, shared snapshot.
        holder = subprocess.Popen([tools['psql'], '-X', '-q', '-A', '-t', '-v', 'ON_ERROR_STOP=1'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=pg_env(source_uri))
        holder.stdin.write(b'BEGIN; LOCK TABLE public.roles IN ACCESS EXCLUSIVE MODE;\n'); holder.stdin.flush()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if sql("SELECT count(*) FROM pg_locks l JOIN pg_database d ON d.oid=l.database WHERE d.datname=" + quote(source_db) + " AND l.mode='AccessExclusiveLock' AND l.granted;") != '0': break
            time.sleep(.05)
        else: raise RuntimeError('fixture table lock not observed')
        start = time.monotonic()
        backup_proc = subprocess.Popen([admin, *create], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={**base_env, 'AEGIS_TEST_POSTGRES_DSN': source_uri}, cwd=state)
        deadline = time.monotonic() + 7
        while time.monotonic() < deadline:
            blocked = sql("SELECT count(*) FROM pg_stat_activity WHERE datname=" + quote(source_db) + " AND application_name='aegis-postgres-backup' AND wait_event_type='Lock' AND backend_xmin IS NOT NULL;")
            if blocked != '0': break
            if backup_proc.poll() is not None: break
            time.sleep(.05)
        else: blocked = '0'
        if blocked == '0':
            holder.communicate(b'ROLLBACK;\n\\q\n', timeout=10); holder = None
            stdout, stderr = backup_proc.communicate(timeout=30)
            save_command('snapshot-initial-attempt', stdout, stderr, backup_proc.returncode, True, time.monotonic() - start)
            raise RuntimeError('backup did not reach an exported read-only snapshot')
        holder.communicate(b"INSERT INTO public.roles(id,name) VALUES(900,'concurrent-after-snapshot'); COMMIT;\n\\q\n", timeout=10)
        check('concurrent-writer-committed', holder.returncode == 0); holder = None
        stdout, stderr = backup_proc.communicate(timeout=240)
        save_command('create-snapshot-backup', stdout, stderr, backup_proc.returncode, True, time.monotonic() - start)
        receipt = json.loads(stdout); result['receipt'] = receipt
        check('sealed-receipt-never-authorizes-activation', receipt['status'] == 'sealed_postgresql_backup' and not receipt['production_activation_authorized'])
        check('snapshot-catalog-covers-every-table', {x['schema'] + '.' + x['name']: x['rows'] for x in receipt['manifest']['tables']} == {k: v['rows'] for k, v in before.items()})
        check('large-object-and-sequence-inventory', receipt['manifest']['large_objects'] == 1 and receipt['manifest']['sequences'] > 0)
        ciphertext = sealed.read_bytes(); approved = hashlib.sha256(ciphertext).hexdigest()
        check('ciphertext-and-independent-receipt', approved == receipt['sealed_sha256'] and b'fixture-sensitive-value' not in ciphertext and b'pgfixture' not in ciphertext)
        stage_args = ['stage-sealed-postgres-backup', '--input', str(sealed), '--key-file', str(key), '--recovery-context', context, '--expected-sha256', approved, '--output-dir', str(stage)]
        staged = json.loads(command('stage-approved-backup', stage_args).stdout)
        check('staging-is-authenticated-only', staged['status'] == 'authenticated_for_staging' and not staged['production_activation_authorized'])
        check('staged-dump-digest', hashlib.sha256((stage / 'database.dump').read_bytes()).hexdigest() == receipt['manifest']['dump_sha256'])
        began = time.monotonic()
        restore = subprocess.run([tools['pg_restore'], '--no-owner', '--no-privileges', '--no-comments', '--exit-on-error', '--single-transaction', '--dbname', target_db, str(stage / 'database.dump')], env=pg_env(target_uri), capture_output=True, timeout=240)
        save_command('restore-new-private-database', restore.stdout, restore.stderr, restore.returncode, True, time.monotonic() - began)
        after = inventory(target_uri)
        check('every-restored-row-and-value-matches-snapshot', after == before)
        check('concurrent-row-excluded-from-restored-snapshot', sql("SELECT count(*) FROM public.roles WHERE name='concurrent-after-snapshot';", target_uri) == '0' and sql("SELECT count(*) FROM public.roles WHERE name='concurrent-after-snapshot';", source_uri) == '1')
        check('restored-large-object-bytes', sql("SELECT encode(lo_get(777),'hex');", target_uri) == '0001ffab')
        check('restored-sequence-high-water', sql("SELECT nextval(pg_get_serial_sequence('public.roles','id'));", target_uri) == '801')
        command('reject-existing-backup', create, False)
        command('reject-existing-stage', stage_args, False)
        for name, flag, value in [('wrong-key','--key-file',str(wrong_key)), ('wrong-context','--recovery-context','other/fixture'), ('wrong-digest','--expected-sha256','0'*64)]:
            arguments = stage_args.copy(); arguments[arguments.index(flag)+1] = value
            destination = state / (name + '-stage'); arguments[arguments.index('--output-dir')+1] = str(destination)
            command('reject-' + name, arguments, False); check(name + '-no-output', not destination.exists())
        tampered = state / 'tampered'; data = bytearray(ciphertext); data[-1] ^= 1; tampered.write_bytes(data)
        arguments = stage_args.copy(); arguments[arguments.index('--input')+1] = str(tampered); arguments[arguments.index('--expected-sha256')+1] = hashlib.sha256(data).hexdigest(); arguments[arguments.index('--output-dir')+1] = str(state/'tampered-stage')
        command('reject-tampering-even-with-new-digest', arguments, False); check('tampered-no-output', not (state/'tampered-stage').exists())
        def rejected_create(name, extra_uri=None, executable=None):
            arguments = create.copy(); destination = state/name; arguments[arguments.index('--output')+1] = str(destination)
            if executable: arguments[arguments.index('--pg-dump')+1] = executable
            command(name, arguments, False, extra_uri or source_uri); check(name+'-no-output', not destination.exists())
        rejected_create('reject-non-dump-tool', executable=tools['psql'])
        sql('CREATE TABLE public.partition_fixture(id int) PARTITION BY RANGE(id);', source_uri)
        rejected_create('reject-unsupported-partition-coverage')
        sql('DROP TABLE public.partition_fixture;', source_uri)
        sql('ALTER TABLE public.local_users ENABLE ROW LEVEL SECURITY; ALTER TABLE public.local_users FORCE ROW LEVEL SECURITY;', source_uri)
        rejected_create('reject-row-security-partial-visibility')
        sql('ALTER TABLE public.local_users NO FORCE ROW LEVEL SECURITY; ALTER TABLE public.local_users DISABLE ROW LEVEL SECURITY;', source_uri)
        if args.tls_ca:
            check('real-verify-full-connected', sql('SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid();', source_uri) == 't')
            assert args.tls_wrong_ca
            rejected_create('reject-wrong-ca', uri(source_db, role, password, extra={'sslrootcert': str(args.tls_wrong_ca.resolve(strict=True))}))
            rejected_create('reject-hostname-mismatch', uri(source_db, role, password, host='127.0.0.1'))
        sql("DELETE FROM public.roles WHERE name='concurrent-after-snapshot';", source_uri)
        check('source-logical-data-unchanged-apart-from-explicit-fixture-write', inventory(source_uri) == before)
        check('config-and-backup-bytes-preserved', hashlib.sha256(config.read_bytes()).hexdigest() == config_hash and hashlib.sha256(sealed.read_bytes()).hexdigest() == approved)
        check('private-tool-workspaces-cleaned', not list(state.glob('.aegis-pg-backup-*')))
        result['table_digests'] = before
        result['status'] = 'PASS'
    finally:
        if holder and holder.poll() is None:
            holder.communicate(b'ROLLBACK;\n\\q\n', timeout=10)
        if backup_proc and backup_proc.poll() is None:
            backup_proc.kill(); backup_proc.communicate(timeout=10)
        result['seconds'] = time.monotonic() - started
        result['counts'] = {status: sum(c['status'] == status for c in checks) for status in ('PASS','FAIL')}
        (out/'result.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
        print(json.dumps({'status':result['status'],'counts':result['counts'],'seconds':result['seconds']}))


if __name__ == '__main__':
    main()
