package radius

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestRadiusConfigUsesDaemonDirectoryGroup(t *testing.T) {
	group := -1
	if os.Geteuid() == 0 {
		group = 65534 // Synthetic non-root group; no system account is modified.
	} else {
		groups, err := os.Getgroups()
		if err != nil {
			t.Fatal(err)
		}
		for _, candidate := range groups {
			if candidate != os.Getegid() {
				group = candidate
				break
			}
		}
	}
	if group < 0 {
		t.Skip("requires root or a distinct supplementary group to exercise remapping")
	}
	directory := t.TempDir()
	if err := os.Chown(directory, -1, group); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0750); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	selected, err := radiusConfigGroup(root)
	if err != nil || selected != group {
		t.Fatalf("config group: %d %v", selected, err)
	}
	for _, name := range []string{"existing", "new", "module-link"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(directory, name)
			target := path
			if name == "module-link" {
				target = filepath.Join(directory, "module-target")
			}
			if name != "new" {
				if err := os.WriteFile(target, []byte("old synthetic configuration"), 0644); err != nil {
					t.Fatal(err)
				}
				if err := os.Chown(target, -1, os.Getegid()); err != nil {
					t.Fatal(err)
				}
			}
			if name == "module-link" {
				if err := os.Symlink(filepath.Base(target), path); err != nil {
					t.Fatal(err)
				}
			}
			if err := writeRadiusConfigFile(root, name, "synthetic credential", selected); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(target)
			if err != nil {
				t.Fatal(err)
			}
			metadata := info.Sys().(*syscall.Stat_t)
			if int(metadata.Gid) != group || int(metadata.Uid) != os.Geteuid() || info.Mode().Perm() != 0640 {
				t.Fatalf("owner/group/mode mismatch: uid=%d gid=%d mode=%o", metadata.Uid, metadata.Gid, info.Mode().Perm())
			}
			if name == "module-link" {
				link, err := os.Lstat(path)
				if err != nil || link.Mode()&os.ModeSymlink == 0 {
					t.Fatal("packaged module symlink was replaced")
				}
			}
			content, err := os.ReadFile(path)
			if err != nil || string(content) != "synthetic credential" {
				t.Fatalf("content mismatch: %v", err)
			}
		})
	}
}

func TestRadiusConfigRejectsEscapesHardLinksAndSpecialFiles(t *testing.T) {
	parent := t.TempDir()
	directory := filepath.Join(parent, "raddb")
	if err := os.Mkdir(directory, 0750); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(parent, "outside")
	if err := os.WriteFile(outside, []byte("unchanged"), 0644); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := os.Symlink("../outside", filepath.Join(directory, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside, filepath.Join(directory, "hardlink")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(directory, "pipe"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"escape", "hardlink", "pipe", ".", "../outside"} {
		t.Run(name, func(t *testing.T) {
			done := make(chan error, 1)
			go func() { done <- writeRadiusConfigFile(root, name, "do not write", os.Getegid()) }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("unsafe target accepted")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("unsafe target blocked the writer")
			}
			content, err := os.ReadFile(outside)
			if err != nil || string(content) != "unchanged" {
				t.Fatal("out-of-root file changed")
			}
			info, err := os.Stat(outside)
			if err != nil || info.Mode().Perm() != 0644 {
				t.Fatal("out-of-root permissions changed")
			}
		})
	}
}
