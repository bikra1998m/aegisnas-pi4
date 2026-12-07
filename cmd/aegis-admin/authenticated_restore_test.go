package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/yourorg/aegisnas-pi4/internal/config"
	"github.com/yourorg/aegisnas-pi4/internal/db"
	"github.com/yourorg/aegisnas-pi4/internal/secrets"
	"github.com/yourorg/aegisnas-pi4/internal/upgrade"
	"gopkg.in/yaml.v3"
)

type authenticatedFixture struct {
	cfg                          *config.Config
	configPath, database         string
	key                          []byte
	options                      authenticatedRestoreOptions
	contents                     upgrade.RollbackPackageContents
	beforeConfig, beforeDatabase []byte
}

func makeAuthenticatedFixture(t *testing.T) *authenticatedFixture {
	t.Helper()
	dir := t.TempDir()
	template, err := os.ReadFile(filepath.Join("..", "..", "configs", "config.example.yaml"))
	require.NoError(t, err)
	configPath := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(configPath, bytes.ReplaceAll(template, []byte("/var/lib/aegisnas"), []byte(filepath.ToSlash(dir))), 0600))
	cfg, err := config.Load(configPath)
	require.NoError(t, err)
	for _, source := range secrets.DiscoverConfigSources(cfg) {
		if strings.HasPrefix(source.Ref, "env:") {
			t.Setenv(strings.TrimPrefix(source.Ref, "env:"), "isolated-fixture-secret")
		}
	}
	handle, err := sql.Open("sqlite", cfg.Database.Path)
	require.NoError(t, err)
	_, err = handle.Exec(`CREATE TABLE schema_version(version INTEGER); INSERT INTO schema_version VALUES (?);
	CREATE TABLE radius_clients(secret TEXT,secret_ref TEXT,enabled INTEGER,transport TEXT);
	CREATE TABLE fixture(value TEXT); INSERT INTO fixture VALUES ('snapshot value');`, db.LatestSchemaVersion())
	require.NoError(t, err)
	require.NoError(t, handle.Close())
	payload, _, _, err := upgrade.CreateRollbackPackage(cfg, configPath)
	require.NoError(t, err)
	contents, err := upgrade.ReadRollbackPackage(bytes.NewReader(payload), int64(len(payload)))
	require.NoError(t, err)
	handle, err = sql.Open("sqlite", cfg.Database.Path)
	require.NoError(t, err)
	_, err = handle.Exec("UPDATE fixture SET value='current value'")
	require.NoError(t, err)
	require.NoError(t, handle.Close())
	key := make([]byte, 32)
	_, err = rand.Read(key)
	require.NoError(t, err)
	keyFile := filepath.Join(dir, "recovery.key")
	require.NoError(t, os.WriteFile(keyFile, key, 0600))
	f := &authenticatedFixture{cfg: cfg, configPath: configPath, database: cfg.Database.Path, key: key, contents: contents,
		options: authenticatedRestoreOptions{input: filepath.Join(dir, "snapshot.sealed"), keyFile: keyFile, recoveryContext: "unit/restore", confirmation: authenticatedRestoreConfirmation}}
	f.beforeConfig, err = os.ReadFile(configPath)
	require.NoError(t, err)
	f.beforeDatabase, err = os.ReadFile(cfg.Database.Path)
	require.NoError(t, err)
	f.seal(t)
	return f
}

func (f *authenticatedFixture) seal(t *testing.T) {
	t.Helper()
	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	manifest, err := json.Marshal(f.contents.Manifest)
	require.NoError(t, err)
	for name, data := range map[string][]byte{"manifest.json": manifest, "config/config.yaml": f.contents.ConfigYAML, "config/system-settings.json": f.contents.SystemSettings, "database/data.db": f.contents.Database} {
		entry, err := archive.Create(name)
		require.NoError(t, err)
		_, err = entry.Write(data)
		require.NoError(t, err)
	}
	require.NoError(t, archive.Close())
	sealed, receipt, err := upgrade.SealRollbackPackage(buffer.Bytes(), f.key, f.options.recoveryContext)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.options.input, sealed, 0600))
	f.options.expectedSHA256 = receipt.SealedSHA256
}

func (f *authenticatedFixture) unchanged(t *testing.T) {
	t.Helper()
	cfg, err := os.ReadFile(f.configPath)
	require.NoError(t, err)
	data, err := os.ReadFile(f.database)
	require.NoError(t, err)
	require.Equal(t, f.beforeConfig, cfg)
	require.Equal(t, f.beforeDatabase, data)
}

func TestAuthenticatedOfflineRestoreRejectionsPreserveDestinations(t *testing.T) {
	for _, name := range []string{"confirmation", "wrong-key", "wrong-context", "wrong-digest", "tampered", "raw-zip", "schema", "snapshot-schema", "live-schema", "manifest-path", "config-path", "missing-reference", "missing-stored-reference", "wal", "shm", "journal", "postgres", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			f := makeAuthenticatedFixture(t)
			ctx := context.Background()
			switch name {
			case "confirmation":
				f.options.confirmation = "yes"
			case "wrong-key":
				require.NoError(t, os.WriteFile(f.options.keyFile, bytes.Repeat([]byte{9}, 32), 0600))
			case "wrong-context":
				f.options.recoveryContext = "different/appliance"
			case "wrong-digest":
				f.options.expectedSHA256 = strings.Repeat("0", 64)
			case "tampered":
				data, err := os.ReadFile(f.options.input)
				require.NoError(t, err)
				data[len(data)-1] ^= 1
				require.NoError(t, os.WriteFile(f.options.input, data, 0600))
				f.options.expectedSHA256 = legacyDigest(data)
			case "raw-zip":
				require.NoError(t, os.WriteFile(f.options.input, []byte("PK unsigned"), 0600))
			case "schema":
				f.contents.Manifest.CurrentSchemaVersion--
				f.seal(t)
			case "manifest-path":
				f.contents.Manifest.DatabasePath = filepath.Join(t.TempDir(), "different.db")
				f.seal(t)
			case "snapshot-schema", "missing-stored-reference":
				path := filepath.Join(t.TempDir(), "snapshot.db")
				require.NoError(t, os.WriteFile(path, f.contents.Database, 0600))
				handle, err := sql.Open("sqlite", path)
				require.NoError(t, err)
				if name == "snapshot-schema" {
					_, err = handle.Exec("UPDATE schema_version SET version=1")
				} else {
					t.Setenv("AEGIS_TEST_STORED_RESTORE_MISSING", "")
					_, err = handle.Exec("INSERT INTO radius_clients VALUES('', 'env:AEGIS_TEST_STORED_RESTORE_MISSING',1,'udp')")
				}
				require.NoError(t, err)
				require.NoError(t, handle.Close())
				f.contents.Database, err = os.ReadFile(path)
				require.NoError(t, err)
				f.seal(t)
			case "live-schema":
				handle, err := sql.Open("sqlite", f.database)
				require.NoError(t, err)
				_, err = handle.Exec("UPDATE schema_version SET version=1")
				require.NoError(t, err)
				require.NoError(t, handle.Close())
				f.beforeDatabase, err = os.ReadFile(f.database)
				require.NoError(t, err)
			case "config-path":
				f.contents.ConfigYAML = bytes.ReplaceAll(f.contents.ConfigYAML, []byte(filepath.ToSlash(f.database)), []byte(filepath.ToSlash(filepath.Join(t.TempDir(), "other.db"))))
				f.seal(t)
			case "missing-reference":
				var values map[string]any
				require.NoError(t, yaml.Unmarshal(f.contents.ConfigYAML, &values))
				radius := values["radius"].(map[string]any)
				radius["secret"] = ""
				radius["secret_ref"] = "env:AEGIS_TEST_RESTORE_MISSING_SECRET"
				t.Setenv("AEGIS_TEST_RESTORE_MISSING_SECRET", "")
				var err error
				f.contents.ConfigYAML, err = yaml.Marshal(values)
				require.NoError(t, err)
				f.seal(t)
			case "wal", "shm", "journal":
				require.NoError(t, os.WriteFile(f.database+"-"+name, []byte("must be preserved"), 0600))
			case "postgres":
				f.cfg.Database.Backend = "postgres"
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			called := false
			_, err := restoreAuthenticatedSQLite(ctx, f.cfg, f.configPath, f.options, func(a, b string) error { called = true; return os.Rename(a, b) })
			require.Error(t, err)
			require.False(t, called)
			f.unchanged(t)
			backups, err := filepath.Glob(filepath.Join(filepath.Dir(f.configPath), ".aegis-restore-before-*"))
			require.NoError(t, err)
			require.Empty(t, backups)
		})
	}
}

func TestAuthenticatedOfflineRestoreCompensatesOnConfigReplacementFailure(t *testing.T) {
	f := makeAuthenticatedFixture(t)
	calls := 0
	_, err := restoreAuthenticatedSQLite(context.Background(), f.cfg, f.configPath, f.options, func(a, b string) error {
		calls++
		if calls == 2 {
			return errors.New("injected config replacement failure")
		}
		return os.Rename(a, b)
	})
	require.ErrorContains(t, err, "injected config replacement failure")
	require.Equal(t, 3, calls)
	f.unchanged(t)
}

func TestAuthenticatedOfflineRestoreRestoresApprovedSnapshot(t *testing.T) {
	f := makeAuthenticatedFixture(t)
	result, err := restoreAuthenticatedSQLite(context.Background(), f.cfg, f.configPath, f.options, os.Rename)
	require.NoError(t, err)
	require.Equal(t, "restored_offline", result.Status)
	require.False(t, result.ProductionActivationAuthorized)
	require.Equal(t, f.options.expectedSHA256, result.Receipt.SealedSHA256)
	handle, err := openOfflineRecoverySQLite(context.Background(), f.database)
	require.NoError(t, err)
	defer handle.Close()
	var value string
	require.NoError(t, handle.QueryRow("SELECT value FROM fixture").Scan(&value))
	require.Equal(t, "snapshot value", value)
	backups, err := filepath.Glob(filepath.Join(filepath.Dir(f.configPath), ".aegis-restore-before-*"))
	require.NoError(t, err)
	require.Len(t, backups, 2)
	for _, path := range backups {
		info, err := os.Stat(path)
		require.NoError(t, err)
		require.True(t, info.Mode().IsRegular())
	}
}
