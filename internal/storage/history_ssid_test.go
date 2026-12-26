package storage

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeHistoryFile(t *testing.T, content string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "history.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	// An old mtime makes any rewrite visible.
	old := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	return dir, p
}

func TestRemoveSavedSSIDs_Rewrites(t *testing.T) {
	dir, p := writeHistoryFile(t, `[
  {"id":"a1","tunnel_name":"office-vpn","start_time":"2026-01-02T10:00:00.123456789+09:00","end_time":"2026-01-02T11:00:00Z","duration_sec":3600,"rx_bytes":9007199254740993,"tx_bytes":20,"disconnect_reason":"user","start_reason":"automation","ssid":"HomeWiFi","extra":{"n":1.50}},
  {"id":"b2","tunnel_name":"home-vpn","start_time":"2026-01-03T10:00:00Z","duration_sec":0,"rx_bytes":0,"tx_bytes":0,"ssid":""},
  {"id":"c3","tunnel_name":"home-vpn","start_time":"2026-01-04T10:00:00Z","duration_sec":5,"rx_bytes":1,"tx_bytes":2}
]`)
	var before []map[string]json.RawMessage
	data, _ := os.ReadFile(p)
	if err := json.Unmarshal(data, &before); err != nil {
		t.Fatal(err)
	}

	NewHistoryStore(dir).RemoveSavedSSIDs()

	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("ssid")) || bytes.Contains(data, []byte("HomeWiFi")) {
		t.Fatalf("Wi-Fi name survived: %s", data)
	}
	var after []map[string]json.RawMessage
	if err := json.Unmarshal(data, &after); err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("sessions %d -> %d", len(before), len(after))
	}
	for i := range before {
		delete(before[i], "ssid")
		if len(after[i]) != len(before[i]) {
			t.Fatalf("record %d fields changed: %v", i, after[i])
		}
		for k, v := range before[i] {
			var a, b bytes.Buffer
			if json.Compact(&a, v) != nil || json.Compact(&b, after[i][k]) != nil || a.String() != b.String() {
				t.Errorf("record %d %s: %s -> %s", i, k, v, after[i][k])
			}
		}
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 && os.PathSeparator == '/' {
		t.Errorf("mode = %v", fi.Mode().Perm())
	}
}

func TestRemoveSavedSSIDs_LeavesOtherFilesAlone(t *testing.T) {
	cases := map[string]string{
		"no ssid":    `[{"id":"a1","tunnel_name":"office-vpn","start_time":"2026-01-02T10:00:00Z"}]`,
		"corrupt":    `[{"id":"a1","ssid":"HomeWiFi"`,
		"wrong type": `[{"id":"a1","ssid":"HomeWiFi","rx_bytes":"lots"}]`,
		"not a list": `{"ssid":"HomeWiFi"}`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			dir, p := writeHistoryFile(t, content)
			before, _ := os.Stat(p)
			NewHistoryStore(dir).RemoveSavedSSIDs()
			data, err := os.ReadFile(p)
			if err != nil || string(data) != content {
				t.Fatalf("file changed: %v %s", err, data)
			}
			if after, _ := os.Stat(p); !after.ModTime().Equal(before.ModTime()) {
				t.Fatal("file was rewritten")
			}
			if _, err := os.Stat(p + ".corrupt"); !os.IsNotExist(err) {
				t.Fatal("migration must not move the file")
			}
		})
	}
}
