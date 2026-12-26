//go:build !windows

package helper

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/korjwl1/wireguide/internal/ipc"
)

// stubHelperLogs points both log names at files in a temp dir.
func stubHelperLogs(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	logPath, errPath := filepath.Join(dir, "helper.log"), filepath.Join(dir, "helper.stderr.log")
	prev := helperLogPath
	t.Cleanup(func() { helperLogPath = prev })
	helperLogPath = func(_, file string) string {
		if file == ipc.HelperLogFileStderr {
			return errPath
		}
		return logPath
	}
	return logPath, errPath
}

func readHelperLog(t *testing.T, params string) (ipc.HelperLogResponse, error) {
	t.Helper()
	out, err := (&Helper{}).handleDiagHelperLog(json.RawMessage(params))
	if err != nil {
		return ipc.HelperLogResponse{}, err
	}
	return out.(ipc.HelperLogResponse), nil
}

func TestDiagHelperLogRejectsBadRequests(t *testing.T) {
	logPath, _ := stubHelperLogs(t)
	if err := os.WriteFile(logPath, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, params := range map[string]string{
		"not json":        `nope`,
		"empty":           `{}`,
		"path as file":    `{"file":"/etc/passwd"}`,
		"traversal":       `{"file":"../helper.log"}`,
		"other name":      `{"file":"LOG"}`,
		"negative offset": `{"file":"log","offset":-1}`,
	} {
		resp, err := readHelperLog(t, params)
		var coded *ipc.CodedError
		var ok bool
		if coded, ok = err.(*ipc.CodedError); !ok || coded.Code != ipc.ErrCodeInvalidParams {
			t.Errorf("%s: err = %#v, want invalid params", name, err)
		}
		if resp.Data != nil {
			t.Errorf("%s returned data", name)
		}
	}
	// A path parameter is not part of the request and changes nothing.
	resp, err := readHelperLog(t, `{"file":"log","path":"/etc/passwd"}`)
	if err != nil || string(resp.Data) != "secret\n" {
		t.Fatalf("resp = %q, %v", resp.Data, err)
	}
}

func TestDiagHelperLogRefusesSymlinkAndNonRegular(t *testing.T) {
	logPath, _ := stubHelperLogs(t)
	target := filepath.Join(filepath.Dir(logPath), "other")
	if err := os.WriteFile(target, []byte("not a log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(what string) {
		t.Helper()
		resp, err := readHelperLog(t, `{"file":"log"}`)
		if err == nil || resp.Data != nil {
			t.Errorf("%s: served %q, err %v", what, resp.Data, err)
		}
		_ = os.RemoveAll(logPath)
	}
	if err := os.Symlink(target, logPath); err != nil {
		t.Fatal(err)
	}
	check("symlink")
	if err := os.Mkdir(logPath, 0o700); err != nil {
		t.Fatal(err)
	}
	check("directory")
	if err := unix.Mkfifo(logPath, 0o600); err != nil {
		t.Fatal(err)
	}
	check("fifo")
	if _, err := readHelperLog(t, `{"file":"log"}`); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
}

func TestDiagHelperLogChunks(t *testing.T) {
	_, errPath := stubHelperLogs(t)
	content := bytes.Repeat([]byte("x"), ipc.HelperLogChunkBytes+7)
	if err := os.WriteFile(errPath, content, 0o600); err != nil {
		t.Fatal(err)
	}
	for offset, want := range map[int]int{0: ipc.HelperLogChunkBytes, ipc.HelperLogChunkBytes: 7, len(content): 0, len(content) + 100: 0} {
		params, _ := json.Marshal(ipc.HelperLogRequest{File: "stderr", Offset: int64(offset)})
		resp, err := readHelperLog(t, string(params))
		if err != nil || len(resp.Data) != want || resp.Size != int64(len(content)) || resp.ModTime.IsZero() {
			t.Errorf("offset %d: %d bytes, size %d, err %v", offset, len(resp.Data), resp.Size, err)
		}
	}
}
