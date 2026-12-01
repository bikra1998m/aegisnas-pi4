package radius

import (
	"fmt"
	"os"
	"syscall"
)

// The packaged raddb directory identifies the group allowed to read daemon
// configuration. Do not make secret-bearing files world-readable to compensate
// for root-owned files created by earlier releases.
func radiusConfigGroup(directory *os.Root) (int, error) {
	info, err := directory.Stat(".")
	if err != nil {
		return 0, err
	}
	if !info.IsDir() {
		return 0, fmt.Errorf("FreeRADIUS config path is not a directory")
	}
	metadata, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("FreeRADIUS config group is unavailable")
	}
	return int(metadata.Gid), nil
}

// Opening a substituted FIFO must not block a privileged configuration writer.
const radiusConfigOpenFlags = syscall.O_NONBLOCK

func radiusConfigSingleLink(info os.FileInfo) bool {
	metadata, ok := info.Sys().(*syscall.Stat_t)
	return ok && metadata.Nlink == 1
}
