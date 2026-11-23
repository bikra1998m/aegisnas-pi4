package upgrade

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

// This distinct domain prevents a PostgreSQL dump being accepted by the SQLite
// recovery reader, even when an operator uses the same key and context.
const postgresRecoveryMagic = "AEGISNAS-PG-RECOVERY\x00\x01"
const MaxPostgreSQLDumpBytes = 512 * 1024 * 1024
const maxPostgreSQLManifestBytes = 1024 * 1024
const MaxSealedPostgreSQLBytes = len(postgresRecoveryMagic) + 28 + 4 + maxPostgreSQLManifestBytes + MaxPostgreSQLDumpBytes

type PostgreSQLBackupTable struct {
	Schema string `json:"schema"`
	Name   string `json:"name"`
	Rows   int64  `json:"rows"`
}

type PostgreSQLBackupManifest struct {
	FormatVersion     int                     `json:"format_version"`
	Kind              string                  `json:"kind"`
	CreatedAt         string                  `json:"created_at"`
	ServerVersion     int                     `json:"server_version_num"`
	Database          string                  `json:"database"`
	ApplicationSchema int                     `json:"application_schema_version"`
	DumpVersion       string                  `json:"pg_dump_version"`
	ToolSHA256        string                  `json:"pg_dump_sha256"`
	DumpSHA256        string                  `json:"dump_sha256"`
	DumpBytes         int64                   `json:"dump_bytes"`
	Tables            []PostgreSQLBackupTable `json:"tables"`
	LargeObjects      int64                   `json:"large_objects"`
	Sequences         int64                   `json:"sequences"`
}

type PostgreSQLBackupReceipt struct {
	RecoveryReceipt
	Manifest PostgreSQLBackupManifest `json:"manifest"`
}

func postgresIdentifier(value string) bool {
	return len(value) > 0 && len(value) <= 63 && utf8.ValidString(value) && !strings.ContainsAny(value, "\x00\r\n")
}

func validSHA256(value string) bool {
	b, err := hex.DecodeString(value)
	return err == nil && len(b) == sha256.Size && value == strings.ToLower(value)
}

func validatePostgreSQLManifest(m PostgreSQLBackupManifest, dump []byte) error {
	timestamp, err := time.Parse(time.RFC3339Nano, m.CreatedAt)
	if err != nil || timestamp.Location() != time.UTC || m.FormatVersion != 1 || m.Kind != "postgresql-custom-logical-backup" ||
		m.ServerVersion < 140000 || m.ServerVersion >= 200000 || m.ApplicationSchema < 1 ||
		!postgresIdentifier(m.Database) || !validSHA256(m.ToolSHA256) || !validSHA256(m.DumpSHA256) ||
		m.DumpBytes < 5 || m.DumpBytes > MaxPostgreSQLDumpBytes || m.DumpBytes != int64(len(dump)) ||
		!bytes.HasPrefix(dump, []byte("PGDMP")) || fmt.Sprintf("%x", sha256.Sum256(dump)) != m.DumpSHA256 ||
		len(m.Tables) == 0 || len(m.Tables) > 4096 || m.Sequences < 0 || m.LargeObjects < 0 {
		return fmt.Errorf("invalid PostgreSQL backup manifest or dump identity")
	}
	major, err := postgresDumpMajor("pg_dump (PostgreSQL) " + m.DumpVersion + "\n")
	if err != nil || major != m.ServerVersion/10000 {
		return fmt.Errorf("PostgreSQL backup tool/server version mismatch")
	}
	seen := map[string]bool{}
	for _, table := range m.Tables {
		id := table.Schema + "\x00" + table.Name
		if !postgresIdentifier(table.Schema) || !postgresIdentifier(table.Name) || table.Rows < 0 || seen[id] {
			return fmt.Errorf("invalid or duplicate PostgreSQL table inventory")
		}
		seen[id] = true
	}
	return nil
}

func sealPostgreSQLDump(dump, key []byte, context string, manifest PostgreSQLBackupManifest) ([]byte, PostgreSQLBackupReceipt, error) {
	if err := validatePostgreSQLManifest(manifest, dump); err != nil {
		return nil, PostgreSQLBackupReceipt{}, err
	}
	aead, aad, err := recoveryCipherForFormat(key, context, postgresRecoveryMagic)
	if err != nil {
		return nil, PostgreSQLBackupReceipt{}, err
	}
	meta, err := json.Marshal(manifest)
	if err != nil || len(meta) > maxPostgreSQLManifestBytes {
		return nil, PostgreSQLBackupReceipt{}, fmt.Errorf("PostgreSQL manifest exceeds limit")
	}
	payload := make([]byte, 4+len(meta)+len(dump))
	defer clear(payload)
	binary.BigEndian.PutUint32(payload, uint32(len(meta)))
	copy(payload[4:], meta)
	copy(payload[4+len(meta):], dump)
	sealed := aead.Seal([]byte(postgresRecoveryMagic), nil, payload, aad)
	return sealed, PostgreSQLBackupReceipt{RecoveryReceipt: recoveryReceipt(sealed, payload, context, "sealed_postgresql_backup"), Manifest: manifest}, nil
}

// OpenSealedPostgreSQLBackup authenticates the entire envelope before interpreting
// metadata or dump bytes. It does not run pg_restore or authorize SQL execution.
func OpenSealedPostgreSQLBackup(sealed, key []byte, context, expectedSHA256 string) (dump []byte, receipt PostgreSQLBackupReceipt, err error) {
	aead, aad, err := recoveryCipherForFormat(key, context, postgresRecoveryMagic)
	if err != nil {
		return nil, receipt, err
	}
	if !validSHA256(expectedSHA256) || len(sealed) > MaxSealedPostgreSQLBytes ||
		len(sealed) < len(postgresRecoveryMagic)+aead.Overhead()+4 || !bytes.HasPrefix(sealed, []byte(postgresRecoveryMagic)) ||
		fmt.Sprintf("%x", sha256.Sum256(sealed)) != expectedSHA256 {
		return nil, receipt, fmt.Errorf("PostgreSQL recovery format, size or independently approved digest is invalid")
	}
	payload, err := aead.Open(nil, nil, sealed[len(postgresRecoveryMagic):], aad)
	if err != nil {
		return nil, receipt, fmt.Errorf("PostgreSQL recovery authentication failed")
	}
	defer func() {
		if err != nil {
			clear(payload)
		}
	}()
	if len(payload) < 4 {
		return nil, receipt, fmt.Errorf("invalid PostgreSQL recovery payload")
	}
	n := int64(binary.BigEndian.Uint32(payload[:4]))
	if n < 1 || n > maxPostgreSQLManifestBytes || n > int64(len(payload)-4) {
		return nil, receipt, fmt.Errorf("invalid PostgreSQL recovery manifest size")
	}
	meta := payload[4 : 4+n]
	var manifest PostgreSQLBackupManifest
	if err = json.Unmarshal(meta, &manifest); err != nil {
		return nil, receipt, fmt.Errorf("invalid PostgreSQL recovery manifest")
	}
	canonical, _ := json.Marshal(manifest)
	// The versioned writer emits canonical JSON. Reject unknown/duplicate keys,
	// alternate encodings and trailing documents instead of accepting ambiguity.
	if !bytes.Equal(canonical, meta) {
		return nil, receipt, fmt.Errorf("PostgreSQL recovery manifest is not canonical")
	}
	dump = payload[4+n:]
	if err = validatePostgreSQLManifest(manifest, dump); err != nil {
		return nil, receipt, err
	}
	receipt = PostgreSQLBackupReceipt{RecoveryReceipt: recoveryReceipt(sealed, payload, context, "authenticated_for_staging"), Manifest: manifest}
	return dump, receipt, nil
}

// StageSealedPostgreSQLBackup writes only to a new private directory after
// authentication. A dump can execute SQL when restored; staging is not approval
// to run it against a production server or an existing database.
func StageSealedPostgreSQLBackup(sealed, key []byte, context, expected, output string) (PostgreSQLBackupReceipt, error) {
	dump, receipt, err := OpenSealedPostgreSQLBackup(sealed, key, context, expected)
	if err != nil {
		return PostgreSQLBackupReceipt{}, err
	}
	defer clear(dump)
	if strings.TrimSpace(output) == "" {
		return PostgreSQLBackupReceipt{}, fmt.Errorf("new PostgreSQL staging directory is required")
	}
	output = filepath.Clean(output)
	if err := trustedRecoveryPath(filepath.Dir(output), false); err != nil {
		return PostgreSQLBackupReceipt{}, err
	}
	if err := os.Mkdir(output, 0700); err != nil {
		return PostgreSQLBackupReceipt{}, fmt.Errorf("create new private PostgreSQL staging directory failed")
	}
	root, err := os.OpenRoot(output)
	if err != nil {
		return PostgreSQLBackupReceipt{}, err
	}
	defer root.Close()
	manifest, _ := json.MarshalIndent(receipt.Manifest, "", "  ")
	for name, value := range map[string][]byte{"database.dump": dump, "manifest.json": append(manifest, '\n')} {
		if err := writeNewRootFile(root, name, value); err != nil {
			return PostgreSQLBackupReceipt{}, fmt.Errorf("write private PostgreSQL staging file failed; incomplete workspace retained")
		}
	}
	return receipt, nil
}
