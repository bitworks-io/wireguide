//go:build !windows

package helper

import (
	"os"

	"golang.org/x/sys/unix"
)

// openLogForRead opens a log for reading without following a symlink at path.
// NONBLOCK keeps a FIFO from hanging the open; the caller requires a regular
// file.
func openLogForRead(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}
