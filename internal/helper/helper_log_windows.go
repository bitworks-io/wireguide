package helper

import (
	"errors"
	"os"
)

// openLogForRead opens a log for reading, refusing a symlink at path. Windows
// has no O_NOFOLLOW; the data directory is writable by administrators only.
func openLogForRead(path string) (*os.File, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file: " + path)
	}
	return os.Open(path)
}
