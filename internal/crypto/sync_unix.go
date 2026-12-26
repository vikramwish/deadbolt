//go:build unix

package crypto

import "os"

// syncDir best-effort fsyncs the parent directory so renames survive power loss
// on POSIX filesystems that support directory fsync.
func syncDir(dir string) {
	df, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = df.Sync()
	_ = df.Close()
}
