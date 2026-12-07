package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
	"github.com/yourorg/aegisnas-pi4/internal/config"
	"github.com/yourorg/aegisnas-pi4/internal/db"
	"github.com/yourorg/aegisnas-pi4/internal/secrets"
	"github.com/yourorg/aegisnas-pi4/internal/upgrade"
)

const authenticatedRestoreConfirmation = "RESTORE AUTHENTICATED SQLITE OFFLINE"

type authenticatedRestoreOptions struct {
	input, keyFile, recoveryContext, expectedSHA256, confirmation string
}

type authenticatedRestoreResult struct {
	Status                         string                  `json:"status"`
	Receipt                        upgrade.RecoveryReceipt `json:"receipt"`
	SchemaVersion                  int                     `json:"schema_version"`
	ProductionActivationAuthorized bool                    `json:"production_activation_authorized"`
	Scope                          string                  `json:"scope"`
}

func newAuthenticatedRestoreCommand() *cobra.Command {
	var options authenticatedRestoreOptions
	command := &cobra.Command{
		Use:   "restore-sealed-upgrade-rollback-package",
		Short: "Authenticate and restore same-schema SQLite/config with every client stopped",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if options.confirmation != authenticatedRestoreConfirmation {
				return fmt.Errorf("--confirm must exactly equal %q; all database clients must already be stopped", authenticatedRestoreConfirmation)
			}
			cfg, err := loadConfig()
			if err != nil {
				return err
			}
			result, err := restoreAuthenticatedSQLite(cmd.Context(), cfg, config.Path(), options, os.Rename)
			if err != nil {
				return err
			}
			encoder := json.NewEncoder(cmd.OutOrStdout())
			encoder.SetIndent("", "  ")
			return encoder.Encode(result)
		},
	}
	command.Flags().StringVar(&options.input, "input", "", "encrypted SQLite recovery archive")
	command.Flags().StringVar(&options.keyFile, "key-file", "", "protected file containing the original 32-byte recovery key")
	command.Flags().StringVar(&options.recoveryContext, "recovery-context", "", "scope from the independent trusted recovery record")
	command.Flags().StringVar(&options.expectedSHA256, "expected-sha256", "", "archive digest from the independent trusted recovery record")
	command.Flags().StringVar(&options.confirmation, "confirm", "", "exact offline maintenance confirmation")
	for _, name := range []string{"input", "key-file", "recovery-context", "expected-sha256", "confirm"} {
		command.MarkFlagRequired(name)
	}
	return command
}

func init() { rootCmd.AddCommand(newAuthenticatedRestoreCommand()) }

// This is an explicitly offline, administrative restore with ordinary I/O-failure
// compensation. It does not stop services, select a release, reset admission state
// or provide a power-loss-safe transaction. Sidecar absence does not prove that
// every external SQLite client has stopped; the operator must ensure that first.
func restoreAuthenticatedSQLite(ctx context.Context, cfg *config.Config, configPath string, options authenticatedRestoreOptions, rename func(string, string) error) (authenticatedRestoreResult, error) {
	result := authenticatedRestoreResult{}
	if options.confirmation != authenticatedRestoreConfirmation {
		return result, fmt.Errorf("explicit offline restore confirmation is required")
	}
	if err := requireLegacySQLite(cfg); err != nil {
		return result, err
	}
	if configPath == "" {
		return result, fmt.Errorf("current configuration path is required")
	}
	for _, path := range []string{configPath, cfg.Database.Path} {
		if err := upgrade.ValidateRecoveryTarget(path); err != nil {
			return result, fmt.Errorf("unsafe restore destination: %w", err)
		}
	}
	// Check before authentication/staging and again immediately before publishing.
	if err := preflightLegacyTargets([]legacyRestoreTarget{{destination: cfg.Database.Path, database: true}, {destination: configPath}}); err != nil {
		return result, err
	}
	key, err := upgrade.ReadRecoveryKey(options.keyFile)
	if err != nil {
		return result, err
	}
	defer clear(key)
	sealed, err := upgrade.ReadRecoveryFile(options.input, int64(upgrade.MaxSealedRollbackBytes))
	if err != nil {
		return result, err
	}
	defer clear(sealed)
	payload, receipt, err := upgrade.OpenSealedRollbackPackage(sealed, key, options.recoveryContext, options.expectedSHA256)
	if err != nil {
		return result, err
	}
	defer clear(payload)
	contents, err := upgrade.ReadRollbackPackage(bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		return result, err
	}
	defer clear(contents.Database)
	defer clear(contents.ConfigYAML)
	defer clear(contents.SystemSettings)
	if contents.Manifest.CurrentSchemaVersion != db.LatestSchemaVersion() || contents.Manifest.TargetSchemaVersion != db.LatestSchemaVersion() {
		return result, fmt.Errorf("authenticated offline restore requires the current runtime schema; use a separately reviewed migration for other versions")
	}
	if !sameLegacyPath(contents.Manifest.DatabasePath, cfg.Database.Path) || !sameLegacyPath(contents.Manifest.ConfigPath, configPath) {
		return result, fmt.Errorf("authenticated recovery manifest selects different configuration or database paths")
	}
	workspace, err := os.MkdirTemp(filepath.Dir(configPath), ".aegis-authenticated-restore-*")
	if err != nil {
		return result, err
	}
	defer os.RemoveAll(workspace)
	extracted, err := upgrade.ExtractRollbackPackageBytes(payload, filepath.Join(workspace, "payload"))
	if err != nil {
		return result, err
	}
	targets, err := validateSQLiteRestore(ctx, cfg, configPath, extracted.DatabasePath, extracted.ConfigPath)
	if err != nil {
		return result, err
	}
	candidate, err := config.LoadCandidate(extracted.ConfigPath)
	if err != nil {
		return result, err
	}
	for _, path := range []string{cfg.Database.Path, extracted.DatabasePath} {
		handle, err := openOfflineRecoverySQLite(ctx, path)
		if err != nil {
			return result, err
		}
		version, versionErr := db.CurrentSchemaVersionHandle(handle)
		var refsErr error
		if path == extracted.DatabasePath && versionErr == nil {
			refsErr = validateRecoveryReferences(ctx, candidate, handle)
		}
		closeErr := handle.Close()
		if versionErr != nil || version != db.LatestSchemaVersion() {
			return result, fmt.Errorf("actual database schema differs from the authenticated manifest or runtime")
		}
		if refsErr != nil {
			return result, refsErr
		}
		if closeErr != nil {
			return result, closeErr
		}
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	for _, path := range []string{configPath, cfg.Database.Path} {
		if err := upgrade.ValidateRecoveryTarget(path); err != nil {
			return result, err
		}
	}
	if err := installLegacyRestore(targets, rename); err != nil {
		return result, err
	}
	return authenticatedRestoreResult{Status: "restored_offline", Receipt: receipt, SchemaVersion: db.LatestSchemaVersion(),
		Scope: "Authenticated same-schema SQLite/config restore; private safety copies retained beside destinations. Review configuration and secret references before starting services. No release activation or admission-state changes."}, nil
}

// immutable=1 avoids creating/changing live WAL/SHM during preflight. The
// caller must already have enforced the offline and no-sidecar preconditions.
func openOfflineRecoverySQLite(ctx context.Context, path string) (*sql.DB, error) {
	file, err := openLegacyRegular(path, legacyBackupLimit)
	if err != nil {
		return nil, err
	}
	file.Close()
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	uriPath := filepath.ToSlash(absolute)
	if runtime.GOOS == "windows" && !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	u := url.URL{Scheme: "file", Path: uriPath, RawQuery: "mode=ro&immutable=1"}
	handle, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	handle.SetMaxOpenConns(1)
	if err = handle.PingContext(ctx); err != nil {
		handle.Close()
		return nil, err
	}
	return handle, nil
}

func validateRecoveryReferences(ctx context.Context, cfg *config.Config, handle *sql.DB) error {
	rows, err := handle.QueryContext(ctx, "SELECT secret != '', COALESCE(secret_ref,'') FROM radius_clients WHERE enabled=1 AND COALESCE(transport,'udp')!='radsec'")
	if err != nil {
		return fmt.Errorf("cannot inspect recovered RADIUS secret references")
	}
	defer rows.Close()
	var stored []secrets.StoredSource
	for rows.Next() {
		var inline bool
		var ref string
		if err = rows.Scan(&inline, &ref); err != nil {
			return fmt.Errorf("cannot inspect recovered RADIUS secret references")
		}
		if ref != "" {
			stored = append(stored, secrets.StoredSource{Field: "stored RADIUS client", Scope: "database", Ref: ref, Required: true})
		}
		if inline {
			stored = append(stored, secrets.StoredSource{Field: "stored RADIUS client", Scope: "database", Inline: true, Required: true})
		}
	}
	if err = rows.Err(); err != nil {
		return fmt.Errorf("cannot inspect recovered RADIUS secret references")
	}
	report := secrets.BuildReport(ctx, cfg, stored)
	if report.Summary.MissingCount > 0 || report.Summary.UnsupportedCount > 0 || report.Summary.ProviderErrorCount > 0 || (report.Policy.Enabled && !report.Policy.AllowInline && report.Summary.InlineCount > 0) {
		return fmt.Errorf("recovered secret references are unavailable or violate the recovered provider policy; provision the approved external material before restore")
	}
	return nil
}
