//go:build unix

package aggregator

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// LockFile guards an aggregator directory against a second `serve`.
const LockFile = ".serve.lock"

// Lock takes the directory's serve lock. Two servers on one directory
// would share one Nym identity (nym-client's databases break under it) and
// overwrite each other's state. The lock goes away with the process.
func Lock(dir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, LockFile), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%s is already being served by another nymprio process", dir)
		}
		return nil, err
	}
	return func() { f.Close() }, nil
}
