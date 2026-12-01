package radius

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/yourorg/aegisnas-pi4/internal/config"
	"github.com/yourorg/aegisnas-pi4/internal/logging"
	"go.uber.org/zap"
)

var (
	runSystemCommand    = func(name string, args ...string) ([]byte, error) { return exec.Command(name, args...).CombinedOutput() }
	systemdPollInterval = 2 * time.Second
)

// ApplyConfig writes the generated FreeRADIUS configuration, validates it,
// and restarts the FreeRADIUS service on appliance builds.
func ApplyConfig(cfg *config.Config) error {
	if err := EnsureBootstrapCertificates(cfg.Radius.CertDir, cfg.Radius.NASIdentifier); err != nil {
		return fmt.Errorf("ensure EAP certificate material: %w", err)
	}

	gen := NewGenerator(cfg)
	fullCfg, err := gen.Generate()
	if err != nil {
		return err
	}

	raddb := ConfigDir()
	if err := os.MkdirAll(raddb, 0755); err != nil {
		return fmt.Errorf("create FreeRADIUS config directory: %w", err)
	}
	root, err := os.OpenRoot(raddb)
	if err != nil {
		return fmt.Errorf("open FreeRADIUS config directory: %w", err)
	}
	defer root.Close()
	groupID, err := radiusConfigGroup(root)
	if err != nil {
		return fmt.Errorf("read FreeRADIUS config group: %w", err)
	}
	files := map[string]string{
		filepath.Join(raddb, "clients.conf"):                      fullCfg.ClientsConf,
		filepath.Join(raddb, "dictionary"):                        fullCfg.Dictionary,
		filepath.Join(raddb, VendorDictionaryFilename):            fullCfg.VendorDictionary,
		filepath.Join(raddb, "mods-enabled", "eap"):               fullCfg.EAPConf,
		filepath.Join(raddb, "mods-config", "files", "authorize"): fullCfg.Users,
		filepath.Join(raddb, "users"):                             fullCfg.Users,
		filepath.Join(raddb, "mods-enabled", "ldap"):              fullCfg.ModsLDAP,
		filepath.Join(raddb, "mods-enabled", "mschap"):            fullCfg.ModsMSCHAP,
		filepath.Join(raddb, "mods-enabled", "sql"):               fullCfg.ModsSQL,
		filepath.Join(raddb, "proxy.conf"):                        fullCfg.ProxyConf,
		filepath.Join(raddb, "sites-enabled", "default"):          fullCfg.SitesDefault,
		filepath.Join(raddb, "sites-enabled", "inner-tunnel"):     fullCfg.SitesInnerTunnel,
		filepath.Join(raddb, "sites-enabled", "aegis-radsec"):     fullCfg.RadSecSite,
	}

	for path, content := range files {
		name, err := filepath.Rel(raddb, path)
		if err != nil {
			return err
		}
		if err := root.MkdirAll(filepath.Dir(name), 0755); err != nil {
			return fmt.Errorf("create dir for %s: %w", path, err)
		}
		// Configuration can contain resolved SQL, LDAP and RADIUS secrets.
		// Preserve the owner and packaged module symlinks, but use raddb's
		// daemon-readable group. A root-created dictionary otherwise becomes
		// unreadable to FreeRADIUS when world access is removed.
		if err := writeRadiusConfigFile(root, name, content, groupID); err != nil {
			return fmt.Errorf("write %s: %w", path, err)
		}
	}

	if err := validateRadiusConfig(); err != nil {
		return err
	}

	if err := restartSystemdService("freeradius", 3*time.Minute); err != nil {
		return err
	}

	logging.L().Info("FreeRADIUS configuration applied and service restarted")
	return nil
}

func writeRadiusConfigFile(root *os.Root, name, content string, groupID int) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|radiusConfigOpenFlags, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || !radiusConfigSingleLink(info) {
		return fmt.Errorf("FreeRADIUS configuration must be a regular, single-link file")
	}
	// Restrict the file before changing its group or writing resolved secrets.
	if err := f.Chmod(0600); err != nil {
		return err
	}
	if groupID >= 0 {
		if err := f.Chown(-1, groupID); err != nil {
			return err
		}
	}
	if err := f.Chmod(0640); err != nil {
		return err
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err := f.WriteString(content); err != nil {
		return err
	}
	return f.Sync()
}

func validateRadiusConfig() error {
	// -X output can include a complete libpq URI, including its password.
	// Do not forward it to API responses, service logs or support bundles.
	if _, err := runSystemCommand("freeradius", "-XC"); err != nil {
		return fmt.Errorf("FreeRADIUS config validation failed: %w (diagnostic output suppressed because it may contain secrets)", err)
	}
	return nil
}

// ApplyVendorIdentityConfig applies FreeRADIUS state and restarts the AegisNAS
// broker so both packet paths switch PENs in the same maintenance operation.
func ApplyVendorIdentityConfig(cfg *config.Config) error {
	if err := ApplyConfig(cfg); err != nil {
		return err
	}
	if err := restartSystemdService("aegis-radius", 2*time.Minute); err != nil {
		return fmt.Errorf("restart aegis-radius after vendor identity change: %w", err)
	}
	return nil
}

func restartSystemdService(service string, timeout time.Duration) error {
	output, restartErr := runSystemCommand("systemctl", "restart", service)
	activeErr := waitForSystemdServiceActive(service, timeout)
	if restartErr != nil {
		if activeErr == nil {
			logging.L().Warn("systemd restart returned an error but service recovered",
				zap.String("service", service),
				zap.Error(restartErr),
				zap.ByteString("output", output))
			return nil
		}
		return fmt.Errorf("restart %s failed: %w\nOutput: %s\nActivation: %v", service, restartErr, output, activeErr)
	}
	if activeErr != nil {
		return fmt.Errorf("%s did not become active after restart: %w\nOutput: %s", service, activeErr, output)
	}
	return nil
}

func waitForSystemdServiceActive(service string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastState string
	var lastErr error
	for {
		output, err := runSystemCommand("systemctl", "is-active", service)
		state := strings.TrimSpace(string(output))
		if err == nil && state == "active" {
			return nil
		}
		lastState = state
		lastErr = err
		if !time.Now().Before(deadline) {
			if lastState == "" {
				lastState = "unknown"
			}
			return fmt.Errorf("%s is not active after %s; last state %q: %w", service, timeout, lastState, lastErr)
		}
		if systemdPollInterval > 0 {
			time.Sleep(systemdPollInterval)
		}
	}
}

// ConfigDir returns the FreeRADIUS configuration directory for the appliance.
func ConfigDir() string {
	raddb := "/etc/freeradius/3.0"
	if _, err := os.Stat(raddb); os.IsNotExist(err) {
		return "/etc/freeradius"
	}
	return raddb
}
