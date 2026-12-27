package utils

import (
	"os"
	"path/filepath"
)

// Outside a container the default key file is a path at the root of the drive. Tests keep theirs in the
// temp folder instead.
func init() {
	if os.Getenv("ARS0N_LOCAL_KEY_FILE") == "" {
		os.Setenv("ARS0N_LOCAL_KEY_FILE", filepath.Join(os.TempDir(), "ars0n-go-test", "master_key"))
	}
}
