package diagbundle

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/korjwl1/wireguide/internal/ipc"
)

// logHelper serves Diag.HelperLog from memory, chunked like the helper.
type logHelper struct {
	fakeHelper
	log []byte
	// shrinkAfter, when positive, replaces the log with a short one after
	// that many calls, as a rotation would.
	shrinkAfter int
	methodGone  bool
	calls       *int
}

func (f logHelper) Call(method string, params, result interface{}) error {
	if method != ipc.MethodDiagHelperLog {
		return f.fakeHelper.Call(method, params, result)
	}
	if f.methodGone {
		return &ipc.Error{Code: ipc.ErrCodeMethodNotFound, Message: "method not found: " + method}
	}
	req := params.(ipc.HelperLogRequest)
	if req.File != ipc.HelperLogFileLog {
		return errors.New("no such file")
	}
	*f.calls++
	log := f.log
	if f.shrinkAfter > 0 && *f.calls > f.shrinkAfter {
		log = []byte("new file\n")
	}
	resp := ipc.HelperLogResponse{Size: int64(len(log))}
	if req.Offset < resp.Size {
		end := min(req.Offset+ipc.HelperLogChunkBytes, resp.Size)
		resp.Data = log[req.Offset:end]
	}
	b, _ := json.Marshal(resp)
	return json.Unmarshal(b, result)
}

// lines returns n bytes of numbered-width lines.
func lines(n int) []byte {
	out := bytes.Repeat([]byte("0123456789abcde\n"), n/16+1)
	return out[:n]
}

func TestFetchHelperLog(t *testing.T) {
	const chunk = ipc.HelperLogChunkBytes
	for name, tc := range map[string]struct {
		size, max, want int
		calls           int
	}{
		"empty":                {0, LogTailBytes, 0, 1},
		"one chunk":            {160, LogTailBytes, 160, 2},
		"multi chunk":          {3*chunk + 160, LogTailBytes, 3*chunk + 160, 5},
		"exact chunk boundary": {2 * chunk, LogTailBytes, 2 * chunk, 3},
		"exactly max":          {2 * chunk, 2 * chunk, 2 * chunk, 3},
		// Truncated: starts at size-max and drops the partial first line.
		"over max": {2*chunk + 8, 2 * chunk, 2*chunk - 8, 3},
	} {
		calls := 0
		log := lines(tc.size)
		data, size, changed, err := fetchHelperLog(logHelper{log: log, calls: &calls}, ipc.HelperLogFileLog, int64(tc.max))
		if err != nil || changed || size != int64(tc.size) {
			t.Fatalf("%s: size %d changed %v err %v", name, size, changed, err)
		}
		if len(data) != tc.want || !bytes.Equal(data, log[len(log)-len(data):]) {
			t.Errorf("%s: got %d bytes, want the last %d", name, len(data), tc.want)
		}
		if calls != tc.calls {
			t.Errorf("%s: %d calls, want %d", name, calls, tc.calls)
		}
	}
}

func TestBundleHelperLogShrinks(t *testing.T) {
	calls := 0
	src := fixture(t)
	log := lines(3 * ipc.HelperLogChunkBytes)
	// The size probe and the first chunk see the old file.
	src.Helper = logHelper{log: log, shrinkAfter: 2, calls: &calls}
	files, _ := buildZip(t, src)
	got := files["logs/helper.log"]
	if len(got) == 0 || len(got) > ipc.HelperLogChunkBytes || !strings.HasSuffix(got, "\n") || strings.Contains(got, "new file") {
		t.Errorf("partial log: %d bytes", len(got))
	}
	if !strings.Contains(files["MANIFEST.txt"], "rotated or shrank") {
		t.Errorf("manifest:\n%s", files["MANIFEST.txt"])
	}
	if calls != 3 {
		t.Errorf("calls = %d, the client must stop", calls)
	}
}

func TestBundleHelperLogSources(t *testing.T) {
	calls := 0
	src := fixture(t)
	src.Helper = logHelper{log: []byte("from the helper\n"), calls: &calls}
	files, _ := buildZip(t, src)
	if files["logs/helper.log"] != "from the helper\n" {
		t.Errorf("RPC not used: %q", files["logs/helper.log"])
	}

	// An older helper, and no helper at all, fall back to the direct read.
	for name, h := range map[string]Caller{"older helper": logHelper{methodGone: true, calls: &calls}, "no helper": nil} {
		src := fixture(t)
		src.Helper = h
		files, _ := buildZip(t, src)
		if !strings.HasPrefix(files["logs/helper.log"], "line one\n") {
			t.Errorf("%s: %q", name, files["logs/helper.log"])
		}
		if strings.Contains(files["MANIFEST.txt"], "helper log:") {
			t.Errorf("%s: nothing was lost:\n%s", name, files["MANIFEST.txt"])
		}
	}

	// Neither works: the manifest says so.
	src = fixture(t)
	src.Helper = logHelper{methodGone: true, calls: &calls}
	if err := os.Remove(src.HelperLogPath); err != nil {
		t.Fatal(err)
	}
	files, _ = buildZip(t, src)
	m := files["MANIFEST.txt"]
	if !strings.Contains(m, "helper log:") || !strings.Contains(m, "older than IPC 1.17") {
		t.Errorf("manifest:\n%s", m)
	}
	if _, ok := files["logs/helper.log"]; ok {
		t.Error("no log should be written")
	}
}
