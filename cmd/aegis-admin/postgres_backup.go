package main

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"
	"github.com/yourorg/aegisnas-pi4/internal/config"
	"github.com/yourorg/aegisnas-pi4/internal/secrets"
	"github.com/yourorg/aegisnas-pi4/internal/upgrade"
)

func newPostgreSQLBackupCommand(stage bool) *cobra.Command {
	var input, output, tool, keyFile, recoveryContext, expected string
	command := &cobra.Command{Use: "create-sealed-postgres-backup", Short: "Create an authenticated encrypted PostgreSQL logical backup", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			key, err := upgrade.ReadRecoveryKey(keyFile)
			if err != nil {
				return err
			}
			defer clear(key)
			var receipt upgrade.PostgreSQLBackupReceipt
			if stage {
				sealed, readErr := upgrade.ReadRecoveryFile(input, int64(upgrade.MaxSealedPostgreSQLBytes))
				if readErr != nil {
					return readErr
				}
				receipt, err = upgrade.StageSealedPostgreSQLBackup(sealed, key, recoveryContext, expected, output)
			} else {
				cfg, loadErr := config.Load(cfgFile)
				if loadErr != nil {
					return fmt.Errorf("load PostgreSQL backup configuration failed")
				}
				if cfg.Validate() != nil {
					return fmt.Errorf("PostgreSQL backup configuration is invalid")
				}
				resolver := secrets.NewResolver(secrets.OptionsFromConfig(cfg))
				receipt, err = upgrade.CreateSealedPostgreSQLBackup(cmd.Context(), cfg.Database, resolver.Resolve, tool, output, key, recoveryContext)
			}
			if err != nil {
				return err
			}
			encoder := json.NewEncoder(cmd.OutOrStdout())
			encoder.SetIndent("", "  ")
			if err = encoder.Encode(receipt); err != nil {
				return fmt.Errorf("write backup receipt failed; inspect the private output")
			}
			return nil
		},
	}
	command.Flags().StringVar(&keyFile, "key-file", "", "protected file containing 32 random key bytes")
	command.Flags().StringVar(&recoveryContext, "recovery-context", "", "independent appliance/recovery-scope identifier")
	command.MarkFlagRequired("key-file")
	command.MarkFlagRequired("recovery-context")
	if stage {
		command.Use = "stage-sealed-postgres-backup"
		command.Short = "Authenticate an approved PostgreSQL backup into a NEW private directory; never restore or activate"
		command.Flags().StringVar(&input, "input", "", "encrypted PostgreSQL backup")
		command.Flags().StringVar(&expected, "expected-sha256", "", "exact sealed digest from the independent recovery record")
		command.Flags().StringVar(&output, "output-dir", "", "new private staging directory")
		for _, name := range []string{"input", "expected-sha256", "output-dir"} {
			command.MarkFlagRequired(name)
		}
	} else {
		command.Flags().StringVar(&tool, "pg-dump", "", "absolute path to a protected pg_dump executable matching the server major")
		command.Flags().StringVar(&output, "output", "", "new encrypted backup file")
		command.MarkFlagRequired("pg-dump")
		command.MarkFlagRequired("output")
	}
	return command
}

func init() { rootCmd.AddCommand(newPostgreSQLBackupCommand(false), newPostgreSQLBackupCommand(true)) }
