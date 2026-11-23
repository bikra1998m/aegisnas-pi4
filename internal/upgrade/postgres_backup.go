package upgrade

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/yourorg/aegisnas-pi4/internal/config"
	"github.com/yourorg/aegisnas-pi4/internal/db"
)

var postgresDumpVersion = regexp.MustCompile(`^pg_dump \(PostgreSQL\) ([0-9]{2}\.[0-9]+)(?: \([A-Za-z0-9.+~:/ _-]+\))?\r?\n?$`)
var postgresConnectionName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,62}$`)
var postgresDNSHost = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)
var postgresSnapshotID = regexp.MustCompile(`^[A-Fa-f0-9]+-[A-Fa-f0-9]+-[0-9]+$`)

func postgresDumpMajor(output string) (int, error) {
	m := postgresDumpVersion.FindStringSubmatch(output)
	if m == nil {
		return 0, fmt.Errorf("pg_dump version output is unsupported")
	}
	major, _ := strconv.Atoi(strings.Split(m[1], ".")[0])
	if major < 14 || major > 19 {
		return 0, fmt.Errorf("pg_dump major version must be between 14 and 19")
	}
	return major, nil
}

type postgresConnection struct {
	URI      string
	Env      []string
	Passfile []byte
}

// Build explicit connection state for both pgx and libpq. Only the password
// file contains the credential; the child environment contains no DSN/password.
func postgresBackupConnection(dsn, workspace string) (postgresConnection, error) {
	bad := func() (postgresConnection, error) {
		return postgresConnection{}, fmt.Errorf("PostgreSQL backup requires a supported explicit single-host URI and TLS parameters")
	}
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.User == nil || u.Fragment != "" || u.Opaque != "" {
		return bad()
	}
	host, user, database := u.Hostname(), u.User.Username(), strings.TrimPrefix(u.Path, "/")
	password, _ := u.User.Password()
	if (!postgresDNSHost.MatchString(host) && net.ParseIP(host) == nil) || !postgresConnectionName.MatchString(user) || !postgresConnectionName.MatchString(database) ||
		len(password) > 4096 || strings.ContainsAny(password, "\x00\r\n") {
		return bad()
	}
	port := u.Port()
	if port == "" {
		port = "5432"
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return bad()
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return bad()
	}
	allowed := map[string]bool{"sslmode": true, "sslrootcert": true, "sslcert": true, "sslkey": true, "connect_timeout": true, "TimeZone": true, "statement_timeout": true}
	for key, values := range q {
		if !allowed[key] || len(values) != 1 || strings.ContainsAny(values[0], "\x00\r\n") {
			return bad()
		}
	}
	switch q.Get("sslmode") {
	case "disable", "require", "verify-ca", "verify-full":
	default:
		return bad()
	}
	if (q.Get("sslcert") == "") != (q.Get("sslkey") == "") {
		return bad()
	}
	if (q.Get("sslmode") == "verify-ca" || q.Get("sslmode") == "verify-full") && q.Get("sslrootcert") == "" {
		return bad()
	}
	for _, key := range []string{"sslrootcert", "sslcert", "sslkey"} {
		if path := q.Get(key); path != "" && (!filepath.IsAbs(path) || len(path) > 4096) {
			return bad()
		}
	}
	timeout := q.Get("connect_timeout")
	if timeout == "" {
		timeout = "10"
	}
	if n, err := strconv.Atoi(timeout); err != nil || n < 1 || n > 300 {
		return bad()
	}
	statementTimeout := q.Get("statement_timeout")
	if statementTimeout == "" {
		statementTimeout = "30000"
	}
	if n, err := strconv.Atoi(statementTimeout); err != nil || n < 1 || n > 1800000 {
		return bad()
	}
	if tz := q.Get("TimeZone"); tz != "" && tz != "UTC" {
		return bad()
	}
	passpath := filepath.Join(workspace, "pgpass")
	escape := strings.NewReplacer(`\`, `\\`, ":", `\:`)
	line := escape.Replace(host) + ":" + port + ":" + escape.Replace(database) + ":" + escape.Replace(user) + ":" + escape.Replace(password) + "\n"
	env := []string{"PGHOST=" + host, "PGPORT=" + port, "PGDATABASE=" + database, "PGUSER=" + user,
		"PGPASSFILE=" + passpath, "PGSSLMODE=" + q.Get("sslmode"), "PGCONNECT_TIMEOUT=" + timeout,
		"PGOPTIONS=-c TimeZone=UTC -c statement_timeout=" + statementTimeout, "PGAPPNAME=aegis-postgres-backup", "PGTARGETSESSIONATTRS=read-write"}
	for _, key := range []string{"sslrootcert", "sslcert", "sslkey"} {
		if value := q.Get(key); value != "" {
			env = append(env, "PG"+strings.ToUpper(key)+"="+value)
		}
		q.Set(key, q.Get(key)) // Explicit empties also suppress pgx home-directory defaults.
	}
	q.Set("connect_timeout", timeout)
	q.Set("statement_timeout", statementTimeout)
	q.Set("TimeZone", "UTC")
	q.Set("application_name", "aegis-postgres-backup")
	q.Set("passfile", passpath)
	q.Set("target_session_attrs", "read-write")
	q.Set("options", "")
	u.User = url.UserPassword(user, password)
	u.Host = net.JoinHostPort(host, port)
	u.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20")
	return postgresConnection{URI: u.String(), Env: env, Passfile: []byte(line)}, nil
}

func postgresToolEnvironment(workspace string, connection []string) []string {
	// Do not inherit AEGIS secret references, PG overrides, shell configuration,
	// or a user's implicit libpq certificate/password files into pg_dump.
	result := []string{"HOME=" + workspace, "USERPROFILE=" + workspace, "APPDATA=" + workspace, "LANG=C", "LC_ALL=C", "TZ=UTC"}
	for _, name := range []string{"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "LD_LIBRARY_PATH"} {
		if value, ok := os.LookupEnv(name); ok {
			result = append(result, name+"="+value)
		}
	}
	return append(result, connection...)
}

type postgresBoundedWriter struct {
	writer    io.Writer
	remaining int64
	cancel    context.CancelFunc
}

func (w *postgresBoundedWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.remaining {
		w.cancel()
		return 0, fmt.Errorf("PostgreSQL tool output exceeds limit")
	}
	n, err := w.writer.Write(p)
	w.remaining -= int64(n)
	if err != nil {
		w.cancel()
	}
	return n, err
}

func runPostgreSQLDump(ctx context.Context, tool string, args, env []string, stdout io.Writer, limit int64) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	command := exec.CommandContext(ctx, tool, args...)
	command.Env, command.WaitDelay = env, 5*time.Second
	for _, value := range env {
		if strings.HasPrefix(value, "HOME=") {
			command.Dir = strings.TrimPrefix(value, "HOME=")
		}
	}
	var diagnostic bytes.Buffer
	defer func() { clear(diagnostic.Bytes()) }()
	command.Stdout = &postgresBoundedWriter{stdout, limit, cancel}
	command.Stderr = &postgresBoundedWriter{&diagnostic, 64 * 1024, cancel}
	if err := command.Run(); err != nil {
		// libpq/OS errors may contain credentials or secret paths. Never echo them.
		return fmt.Errorf("pg_dump execution failed or exceeded its deadline/output bound; sensitive diagnostics suppressed")
	}
	if diagnostic.Len() != 0 {
		return fmt.Errorf("pg_dump emitted diagnostics; backup refused for review")
	}
	return nil
}

func postgresToolDigest(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("pg_dump requires an absolute protected executable path")
	}
	if err := trustedRecoveryPath(path, false); err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open pg_dump executable failed")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 128*1024*1024 {
		return "", fmt.Errorf("invalid pg_dump executable")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, 128*1024*1024+1))
	current, statErr := os.Lstat(path)
	if err != nil || statErr != nil || n != info.Size() || !os.SameFile(info, current) || current.Size() != info.Size() || current.ModTime() != info.ModTime() {
		return "", fmt.Errorf("pg_dump executable changed while reading")
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}

// CreateSealedPostgreSQLBackup reads a primary PostgreSQL database through a
// shared read-only snapshot. It never migrates, seeds, restores or activates it.
// Credentials, tool diagnostics and row values are excluded from the receipt.
func CreateSealedPostgreSQLBackup(ctx context.Context, cfg config.DatabaseConfig, resolve func(context.Context, string) (string, error), tool, output string, key []byte, recoveryContext string) (receipt PostgreSQLBackupReceipt, resultErr error) {
	var empty PostgreSQLBackupReceipt
	if ctx == nil {
		return empty, fmt.Errorf("backup context is required")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	if _, _, err := recoveryCipherForFormat(key, recoveryContext, postgresRecoveryMagic); err != nil {
		return empty, err
	}
	if strings.TrimSpace(output) == "" {
		return empty, fmt.Errorf("new backup output path is required")
	}
	if _, err := os.Lstat(output); !os.IsNotExist(err) {
		return empty, fmt.Errorf("backup output must not exist")
	}
	parent, err := filepath.Abs(filepath.Dir(output))
	if err != nil {
		return empty, fmt.Errorf("invalid backup output parent")
	}
	if err = trustedRecoveryPath(parent, false); err != nil {
		return empty, err
	}
	plan, err := db.BuildConnectionPlan(ctx, cfg, resolve)
	if err != nil || plan.Dialect != db.DialectPostgreSQL {
		return empty, fmt.Errorf("PostgreSQL backup connection policy failed")
	}
	// pgx also reads process-wide PG variables. Refuse ambiguity rather than
	// mutate the process environment (which would race other database clients).
	for _, entry := range os.Environ() {
		if strings.HasPrefix(strings.ToUpper(strings.SplitN(entry, "=", 2)[0]), "PG") {
			return empty, fmt.Errorf("unset ambient PG variables; backup uses only configured database policy")
		}
	}
	toolHash, err := postgresToolDigest(tool)
	if err != nil {
		return empty, err
	}
	workspace, err := os.MkdirTemp(parent, ".aegis-pg-backup-")
	if err != nil {
		return empty, fmt.Errorf("create private backup workspace failed")
	}
	// Remove only our new directory within the checked, explicitly selected
	// parent. A cleanup failure must not be reported as a successful backup.
	if filepath.Dir(workspace) != parent || !strings.HasPrefix(filepath.Base(workspace), ".aegis-pg-backup-") {
		return empty, fmt.Errorf("unexpected private backup workspace; cleanup refused")
	}
	defer func() {
		if err := os.RemoveAll(workspace); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("private backup workspace cleanup failed; encrypted output may already exist"))
			receipt = empty
		}
	}()
	connection, err := postgresBackupConnection(plan.DataSourceName, workspace)
	if err != nil {
		return empty, err
	}
	defer clear(connection.Passfile)
	uri, _ := url.Parse(connection.URI)
	for _, name := range []string{"sslrootcert", "sslcert", "sslkey"} {
		if path := uri.Query().Get(name); path != "" {
			if err := trustedRecoveryPath(path, name == "sslkey"); err != nil {
				return empty, fmt.Errorf("PostgreSQL TLS file trust check failed")
			}
		}
	}
	if err = WriteSealedRecoveryFile(filepath.Join(workspace, "pgpass"), connection.Passfile); err != nil {
		return empty, fmt.Errorf("write private PostgreSQL password file failed")
	}
	env := postgresToolEnvironment(workspace, connection.Env)
	versionCtx, versionCancel := context.WithTimeout(ctx, 10*time.Second)
	var version bytes.Buffer
	err = runPostgreSQLDump(versionCtx, tool, []string{"--version"}, env, &version, 4096)
	versionCancel()
	if err != nil {
		return empty, err
	}
	major, err := postgresDumpMajor(version.String())
	if err != nil {
		return empty, err
	}
	parsed, err := pgx.ParseConfig(connection.URI)
	if err != nil {
		return empty, fmt.Errorf("PostgreSQL backup connection configuration failed")
	}
	conn, err := pgx.ConnectConfig(ctx, parsed)
	if err != nil {
		return empty, fmt.Errorf("PostgreSQL backup connection failed")
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		conn.Close(cleanup)
	}()
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return empty, fmt.Errorf("begin read-only PostgreSQL snapshot failed")
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		tx.Rollback(cleanup)
	}()
	manifest := PostgreSQLBackupManifest{FormatVersion: 1, Kind: "postgresql-custom-logical-backup", CreatedAt: time.Now().UTC().Format(time.RFC3339Nano), ToolSHA256: toolHash, DumpVersion: postgresDumpVersion.FindStringSubmatch(version.String())[1]}
	var standby bool
	if err = tx.QueryRow(ctx, "SELECT current_setting('server_version_num')::int, current_database(), pg_is_in_recovery()").Scan(&manifest.ServerVersion, &manifest.Database, &standby); err != nil || standby || manifest.ServerVersion/10000 != major {
		return empty, fmt.Errorf("backup requires a primary and matching pg_dump/server major versions")
	}
	for _, query := range []string{"SET LOCAL row_security = off", "SET LOCAL lock_timeout = '10s'"} {
		if _, err = tx.Exec(ctx, query); err != nil {
			return empty, fmt.Errorf("set PostgreSQL backup safety policy failed")
		}
	}
	if err = tx.QueryRow(ctx, "SELECT COALESCE(MAX(version),0) FROM public.schema_version").Scan(&manifest.ApplicationSchema); err != nil || manifest.ApplicationSchema != db.LatestSchemaVersion() {
		return empty, fmt.Errorf("backup requires the current AegisNAS schema in public; no migration was performed")
	}
	var unsupported int
	if err = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM pg_catalog.pg_extension WHERE extname <> 'plpgsql') + (SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' AND (c.relkind IN ('f','m','p') OR (c.relkind='r' AND c.relpersistence <> 'p')))`).Scan(&unsupported); err != nil || unsupported != 0 {
		return empty, fmt.Errorf("extensions, foreign/partitioned/materialized or unlogged tables require separate backup coverage")
	}
	var snapshot string
	if err = tx.QueryRow(ctx, "SELECT pg_catalog.pg_export_snapshot()").Scan(&snapshot); err != nil || !postgresSnapshotID.MatchString(snapshot) {
		return empty, fmt.Errorf("export PostgreSQL snapshot failed")
	}
	rows, err := tx.Query(ctx, `SELECT n.nspname,c.relname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind='r' AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' ORDER BY n.nspname,c.relname`)
	if err != nil {
		return empty, fmt.Errorf("inventory PostgreSQL tables failed")
	}
	for rows.Next() {
		var table PostgreSQLBackupTable
		if err = rows.Scan(&table.Schema, &table.Name); err != nil || !postgresIdentifier(table.Schema) || !postgresIdentifier(table.Name) || len(manifest.Tables) >= 4096 {
			rows.Close()
			return empty, fmt.Errorf("invalid or excessive PostgreSQL table inventory")
		}
		manifest.Tables = append(manifest.Tables, table)
	}
	rows.Close()
	if rows.Err() != nil || len(manifest.Tables) == 0 {
		return empty, fmt.Errorf("incomplete PostgreSQL table inventory")
	}
	for i := range manifest.Tables {
		table := &manifest.Tables[i]
		if err = tx.QueryRow(ctx, "SELECT count(*) FROM ONLY "+pgx.Identifier{table.Schema, table.Name}.Sanitize()).Scan(&table.Rows); err != nil {
			return empty, fmt.Errorf("PostgreSQL snapshot count failed; no partial backup accepted")
		}
	}
	if err = tx.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_largeobject_metadata").Scan(&manifest.LargeObjects); err != nil {
		return empty, fmt.Errorf("inventory PostgreSQL large objects failed")
	}
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind='S' AND n.nspname !~ '^pg_'`).Scan(&manifest.Sequences); err != nil {
		return empty, fmt.Errorf("inventory PostgreSQL sequences failed")
	}
	dumpPath := filepath.Join(workspace, "database.dump")
	f, err := os.OpenFile(dumpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return empty, fmt.Errorf("create private dump file failed")
	}
	err = runPostgreSQLDump(ctx, tool, []string{"--format=custom", "--compress=0", "--no-password", "--lock-wait-timeout=10000", "--snapshot=" + snapshot}, env, f, MaxPostgreSQLDumpBytes)
	closeErr := f.Close()
	if err != nil {
		return empty, err
	}
	if closeErr != nil {
		return empty, fmt.Errorf("close PostgreSQL dump failed")
	}
	if current, err := postgresToolDigest(tool); err != nil || current != toolHash {
		return empty, fmt.Errorf("pg_dump executable changed during backup")
	}
	dump, err := ReadRecoveryFile(dumpPath, MaxPostgreSQLDumpBytes)
	if err != nil {
		return empty, fmt.Errorf("read bounded PostgreSQL dump failed")
	}
	defer clear(dump)
	manifest.DumpBytes = int64(len(dump))
	manifest.DumpSHA256 = fmt.Sprintf("%x", sha256.Sum256(dump))
	sealed, receipt, err := sealPostgreSQLDump(dump, key, recoveryContext, manifest)
	if err != nil {
		return empty, err
	}
	if err = tx.Rollback(ctx); err != nil {
		return empty, fmt.Errorf("finish read-only backup transaction failed")
	}
	if err = WriteSealedRecoveryFile(output, sealed); err != nil {
		return empty, err
	}
	return receipt, nil
}
