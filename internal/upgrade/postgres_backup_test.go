package upgrade

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"github.com/yourorg/aegisnas-pi4/internal/config"
)

func TestMain(m *testing.M) {
	if mode := os.Getenv("AEGIS_PG_DUMP_TEST_HELPER"); mode != "" {
		switch mode {
		case "success":
			fmt.Print("PGDMP-fixture")
		case "warning":
			fmt.Fprint(os.Stderr, "private-DSN-and-password")
			fmt.Print("PGDMP-fixture")
		case "failure":
			fmt.Fprint(os.Stderr, "private-DSN-and-password")
			os.Exit(2)
		case "stdout-limit":
			fmt.Print(strings.Repeat("x", 4096))
		case "stderr-limit":
			fmt.Fprint(os.Stderr, strings.Repeat("x", 128*1024))
		case "timeout":
			time.Sleep(30 * time.Second)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func postgresPackageFixture() ([]byte, PostgreSQLBackupManifest) {
	dump := []byte("PGDMP-fixture-sensitive-rows")
	return dump, PostgreSQLBackupManifest{FormatVersion: 1, Kind: "postgresql-custom-logical-backup", CreatedAt: "2026-11-23T00:00:00Z", ServerVersion: 180006, Database: "aegis_fixture", ApplicationSchema: 103, DumpVersion: "18.6", ToolSHA256: strings.Repeat("a", 64), DumpSHA256: fmt.Sprintf("%x", sha256.Sum256(dump)), DumpBytes: int64(len(dump)), Tables: []PostgreSQLBackupTable{{Schema: "public", Name: "roles", Rows: 2}}, LargeObjects: 1, Sequences: 1}
}

func TestPostgreSQLSealedRoundTripAndStaging(t *testing.T) {
	r := require.New(t)
	dump, manifest := postgresPackageFixture()
	key := bytes.Repeat([]byte{19}, 32)
	sealed, receipt, err := sealPostgreSQLDump(dump, key, "fixture/pg-1", manifest)
	r.NoError(err)
	r.NotContains(string(sealed), "sensitive-rows")
	r.NotContains(string(sealed), "aegis_fixture")
	r.False(receipt.ProductionActivationAuthorized)
	opened, staged, err := OpenSealedPostgreSQLBackup(sealed, key, "fixture/pg-1", receipt.SealedSHA256)
	r.NoError(err)
	r.Equal(dump, opened)
	r.Equal(manifest, staged.Manifest)
	r.Equal("authenticated_for_staging", staged.Status)
	other, _, err := sealPostgreSQLDump(dump, key, "fixture/pg-1", manifest)
	r.NoError(err)
	r.NotEqual(sealed, other)
	_, _, err = OpenSealedPostgreSQLBackup(other, key, "fixture/pg-1", receipt.SealedSHA256)
	r.Error(err)
	parent := t.TempDir()
	r.NoError(os.Chmod(parent, 0700))
	out := filepath.Join(parent, "stage")
	actual, err := StageSealedPostgreSQLBackup(sealed, key, "fixture/pg-1", receipt.SealedSHA256, out)
	r.NoError(err)
	r.False(actual.ProductionActivationAuthorized)
	file, err := os.ReadFile(filepath.Join(out, "database.dump"))
	r.NoError(err)
	r.Equal(dump, file)
	_, err = StageSealedPostgreSQLBackup(sealed, key, "fixture/pg-1", receipt.SealedSHA256, out)
	r.Error(err)
	if runtime.GOOS == "linux" {
		info, err := os.Stat(out)
		r.NoError(err)
		r.Equal(os.FileMode(0700), info.Mode().Perm())
		for _, name := range []string{"manifest.json", "database.dump"} {
			info, err := os.Stat(filepath.Join(out, name))
			r.NoError(err)
			r.Equal(os.FileMode(0600), info.Mode().Perm())
		}
	}
}

func TestPostgreSQLAuthenticationBeforeStaging(t *testing.T) {
	dump, manifest := postgresPackageFixture()
	key := bytes.Repeat([]byte{31}, 32)
	sealed, receipt, err := sealPostgreSQLDump(dump, key, "fixture", manifest)
	require.NoError(t, err)
	for _, name := range []string{"wrong-key", "wrong-context", "wrong-digest", "uppercase-digest", "tampered-with-new-digest", "truncated", "plain-dump"} {
		t.Run(name, func(t *testing.T) {
			data, k, scope, digest := bytes.Clone(sealed), bytes.Clone(key), "fixture", receipt.SealedSHA256
			switch name {
			case "wrong-key":
				k[0] ^= 1
			case "wrong-context":
				scope = "different"
			case "wrong-digest":
				digest = strings.Repeat("0", 64)
			case "uppercase-digest":
				digest = strings.ToUpper(digest)
			case "tampered-with-new-digest":
				data[len(data)-1] ^= 1
				digest = fmt.Sprintf("%x", sha256.Sum256(data))
			case "truncated":
				data = data[:12]
				digest = fmt.Sprintf("%x", sha256.Sum256(data))
			case "plain-dump":
				data = dump
				digest = fmt.Sprintf("%x", sha256.Sum256(data))
			}
			out := filepath.Join(t.TempDir(), "must-not-exist")
			_, err := StageSealedPostgreSQLBackup(data, k, scope, digest, out)
			require.Error(t, err)
			_, err = os.Lstat(out)
			require.True(t, os.IsNotExist(err))
		})
	}
	sqlite, oldReceipt, err := SealRollbackPackage(recoveryTestZIP(t, nil), key, "fixture")
	require.NoError(t, err)
	_, _, err = OpenSealedPostgreSQLBackup(sqlite, key, "fixture", oldReceipt.SealedSHA256)
	require.Error(t, err)
	_, _, err = OpenSealedRollbackPackage(sealed, key, "fixture", receipt.SealedSHA256)
	require.Error(t, err)
}

func TestPostgreSQLRejectsAuthenticatedMalformedPayload(t *testing.T) {
	dump, manifest := postgresPackageFixture()
	key := bytes.Repeat([]byte{7}, 32)
	for _, name := range []string{"unknown-field", "duplicate-field", "trailing-document", "huge-manifest", "short-header", "wrong-dump-hash", "wrong-tool-major", "duplicate-table", "negative-count", "wrong-kind", "wrong-format", "bad-timestamp", "non-custom-dump", "wrong-size"} {
		t.Run(name, func(t *testing.T) {
			m := manifest
			m.Tables = append([]PostgreSQLBackupTable(nil), manifest.Tables...)
			body := bytes.Clone(dump)
			switch name {
			case "wrong-dump-hash":
				m.DumpSHA256 = strings.Repeat("b", 64)
			case "wrong-tool-major":
				m.DumpVersion = "14.24"
			case "duplicate-table":
				m.Tables = append(m.Tables, m.Tables[0])
			case "negative-count":
				m.Tables[0].Rows = -1
			case "wrong-kind":
				m.Kind = "sqlite"
			case "wrong-format":
				m.FormatVersion = 2
			case "bad-timestamp":
				m.CreatedAt = "yesterday"
			case "non-custom-dump":
				body[0] = 'X'
				m.DumpSHA256 = fmt.Sprintf("%x", sha256.Sum256(body))
			case "wrong-size":
				m.DumpBytes++
			}
			meta, _ := json.Marshal(m)
			switch name {
			case "unknown-field":
				meta = append(append([]byte{}, meta[:len(meta)-1]...), []byte(`,"unknown":true}`)...)
			case "duplicate-field":
				meta = append(append([]byte{}, meta[:len(meta)-1]...), []byte(`,"format_version":1}`)...)
			case "trailing-document":
				meta = append(meta, []byte(`{}`)...)
			}
			payload := make([]byte, 4)
			binary.BigEndian.PutUint32(payload, uint32(len(meta)))
			payload = append(payload, meta...)
			payload = append(payload, body...)
			if name == "huge-manifest" {
				binary.BigEndian.PutUint32(payload, maxPostgreSQLManifestBytes+1)
			}
			if name == "short-header" {
				payload = payload[:1]
			}
			aead, aad, err := recoveryCipherForFormat(key, "fixture", postgresRecoveryMagic)
			require.NoError(t, err)
			sealed := aead.Seal([]byte(postgresRecoveryMagic), nil, payload, aad)
			_, _, err = OpenSealedPostgreSQLBackup(sealed, key, "fixture", fmt.Sprintf("%x", sha256.Sum256(sealed)))
			require.Error(t, err)
		})
	}
}

func TestPostgreSQLConnectionPolicyAndCredentialIsolation(t *testing.T) {
	r := require.New(t)
	workspace := t.TempDir()
	password := `space :\'"@$+% password`
	u := &url.URL{Scheme: "postgres", Host: "localhost:5433", Path: "/aegis", User: url.UserPassword("backup_user", password), RawQuery: "sslmode=disable&TimeZone=UTC&statement_timeout=15000"}
	c, err := postgresBackupConnection(u.String(), workspace)
	r.NoError(err)
	r.NotContains(strings.Join(c.Env, "\n"), password)
	r.NotContains(strings.Join(c.Env, "\n"), "PGPASSWORD=")
	r.Contains(string(c.Passfile), `space \:\\'"@$+% password`)
	parsed, err := pgx.ParseConfig(c.URI)
	r.NoError(err)
	r.Equal(password, parsed.Password)
	r.Equal("localhost", parsed.Host)
	r.Equal(uint16(5433), parsed.Port)
	r.Equal("UTC", parsed.RuntimeParams["TimeZone"])
	r.Nil(parsed.TLSConfig)
	t.Setenv("AEGIS_SECRET_POSTGRES_DSN", "not-for-child")
	t.Setenv("PGPASSWORD", "not-for-child")
	t.Setenv("PGSERVICE", "not-for-child")
	env := postgresToolEnvironment(workspace, c.Env)
	r.NotContains(strings.Join(env, "\n"), "not-for-child")
	for _, raw := range []string{"host=localhost dbname=aegis", "postgres://u:p@localhost/aegis?sslmode=prefer", "postgres://u:p@localhost/aegis?sslmode=verify-full", "postgres://u:p@localhost/aegis?sslmode=disable&options=-crow_security=on", "postgres://u:p@localhost/aegis?sslmode=disable&sslmode=require", "postgres://u:p@localhost/aegis?sslmode=disable&password=bad", "postgres://u:p@localhost/aegis?sslmode=disable&connect_timeout=0", "postgres://u:p@localhost/aegis?sslmode=disable&sslcert=relative&sslkey=relative", "postgres://u:bad%0Asecret@localhost/aegis?sslmode=disable", "postgres://u:p@localhost/other%3Dhost?sslmode=disable", "postgres://u:p@localhost,other/aegis?sslmode=disable"} {
		_, err := postgresBackupConnection(raw, workspace)
		r.Error(err, raw)
		r.NotContains(err.Error(), "secret")
	}
}

func TestPostgreSQLToolBoundaries(t *testing.T) {
	exe, err := os.Executable()
	require.NoError(t, err)
	for _, mode := range []string{"success", "warning", "failure", "stdout-limit", "stderr-limit", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			var output bytes.Buffer
			env := append(postgresToolEnvironment(t.TempDir(), nil), "AEGIS_PG_DUMP_TEST_HELPER="+mode)
			err := runPostgreSQLDump(ctx, exe, nil, env, &output, 100)
			if mode == "success" {
				require.NoError(t, err)
				require.Equal(t, "PGDMP-fixture", output.String())
			} else {
				require.Error(t, err)
				require.NotContains(t, err.Error(), "private-DSN-and-password")
			}
			require.LessOrEqual(t, output.Len(), 100)
		})
	}
	for _, v := range []string{"pg_dump (PostgreSQL) 14.24 (Ubuntu 14.24-0ubuntu0.22.04.1)\n", "pg_dump (PostgreSQL) 18.6\r\n"} {
		_, err := postgresDumpMajor(v)
		require.NoError(t, err)
	}
	for _, v := range []string{"pg_restore (PostgreSQL) 18.6\n", "pg_dump (PostgreSQL) 13.20\n", "pg_dump (PostgreSQL) 99.1\n", "pg_dump (PostgreSQL) 18.6\nextra"} {
		_, err := postgresDumpMajor(v)
		require.Error(t, err)
	}
}

func TestPostgreSQLBackupRejectsBeforeConnecting(t *testing.T) {
	parent := t.TempDir()
	require.NoError(t, os.Chmod(parent, 0700))
	key := bytes.Repeat([]byte{3}, 32)
	cfg := config.DatabaseConfig{Backend: "sqlite", Path: filepath.Join(parent, "unused.db")}
	_, err := CreateSealedPostgreSQLBackup(context.Background(), cfg, nil, "not-a-tool", filepath.Join(parent, "backup"), key, "fixture")
	require.Error(t, err)
	_, err = os.Stat(cfg.Path)
	require.True(t, os.IsNotExist(err))
	cfg.Backend = "postgres"
	cfg.DSNRef = "env:fixture"
	cfg.SSLMode = "disable"
	cfg.AllowUnsafePostgreSQLSSLMode = true
	_, err = CreateSealedPostgreSQLBackup(context.Background(), cfg, func(context.Context, string) (string, error) { return "", fmt.Errorf("credential-value") }, "not-a-tool", filepath.Join(parent, "backup"), key, "fixture")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "credential-value")
	require.NoError(t, os.WriteFile(filepath.Join(parent, "existing"), []byte("preserve"), 0600))
	_, err = CreateSealedPostgreSQLBackup(context.Background(), cfg, nil, "not-a-tool", filepath.Join(parent, "existing"), key, "fixture")
	require.Error(t, err)
	value, _ := os.ReadFile(filepath.Join(parent, "existing"))
	require.Equal(t, "preserve", string(value))
	_, err = CreateSealedPostgreSQLBackup(context.Background(), cfg, nil, "not-a-tool", filepath.Join(parent, "backup"), key[:31], "fixture")
	require.Error(t, err)
}
