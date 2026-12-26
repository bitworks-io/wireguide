package helper

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"runtime"

	"github.com/korjwl1/wireguide/internal/ipc"
	"github.com/korjwl1/wireguide/internal/logrotate"
)

// helperLogPath maps a Diag.HelperLog file name to the helper's own log path,
// "" when this platform keeps no such file. These are the only paths the
// method can reach. A package var for tests.
var helperLogPath = func(dataDir, file string) string {
	switch runtime.GOOS {
	case "darwin":
		if file == ipc.HelperLogFileStderr {
			return logrotate.HelperStderrPath
		}
		return logrotate.HelperLogPath
	case "windows":
		if file == ipc.HelperLogFileStderr {
			return filepath.Join(dataDir, logrotate.WindowsPanicLogName)
		}
		return filepath.Join(dataDir, logrotate.WindowsLogName)
	}
	return ""
}

// handleDiagHelperLog implements the read-only Diag.HelperLog. The log files
// are root-only, so the diagnostics bundle reads them through the helper. The
// request selects one of two fixed files by name; there is no path parameter.
// Errors for a bad request must be returned as an unwrapped *ipc.CodedError
// for the server to send the invalid-params code.
func (h *Helper) handleDiagHelperLog(params json.RawMessage) (interface{}, error) {
	invalid := func(msg string) error {
		return &ipc.CodedError{Code: ipc.ErrCodeInvalidParams, Message: "helper log: " + msg}
	}
	var req ipc.HelperLogRequest
	if err := json.Unmarshal(params, &req); err != nil {
		return nil, invalid("malformed request")
	}
	if req.File != ipc.HelperLogFileLog && req.File != ipc.HelperLogFileStderr {
		return nil, invalid(`file must be "log" or "stderr"`)
	}
	if req.Offset < 0 {
		return nil, invalid("offset must not be negative")
	}
	path := helperLogPath(h.dataDir, req.File)
	if path == "" {
		return nil, errors.New("helper log: no log file on this platform")
	}
	f, err := openLogForRead(path)
	if err != nil {
		return nil, fmt.Errorf("helper log: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("helper log: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("helper log: %s is not a regular file", path)
	}
	resp := ipc.HelperLogResponse{Size: fi.Size(), ModTime: fi.ModTime()}
	if n := fi.Size() - req.Offset; n > 0 {
		buf := make([]byte, min(n, ipc.HelperLogChunkBytes))
		read, err := f.ReadAt(buf, req.Offset)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("helper log: %w", err)
		}
		resp.Data = buf[:read]
	}
	return resp, nil
}
