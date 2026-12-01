//go:build !linux

package radius

import "os"

// Non-Linux builds exercise content handling; Linux appliance ownership is
// enforced by config_permissions_linux.go, not represented as Windows ACLs.
func radiusConfigGroup(*os.Root) (int, error) { return -1, nil }

const radiusConfigOpenFlags = 0

func radiusConfigSingleLink(os.FileInfo) bool { return true }
