package diagbundle

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/korjwl1/wireguide/internal/ipc"
)

const (
	privPub2    = "bWFkZS11cC1wZWVyLW51bWJlci10d28ta2V5LTMyYnk="
	strayPub    = "c3RyYXktcHVibGljLWtleS1uby1jb25maWctaGFzaXQ="
	testHook    = `iptables -A FORWARD -i %i -j ACCEPT && echo "up" > /tmp/corp.example`
	testHook2   = "/usr/local/bin/office-vpn-down.sh corp.example"
	testNote    = "note: ask the office desk for the door code"
	testHistory = `[{"id":"h1","tunnel_name":"history-marker"}]`
)

// leakyHelper answers like fakeHelper but puts secrets into Tunnel.Status, as
// a helper response that (wrongly) carried them would.
type leakyHelper struct {
	fakeHelper
	text string
}

func (f leakyHelper) Call(method string, params, result interface{}) error {
	if method != ipc.MethodStatus {
		return f.fakeHelper.Call(method, params, result)
	}
	b, _ := json.Marshal(map[string]string{"detail": f.text})
	return json.Unmarshal(b, result)
}

func hexKey(t *testing.T, k string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(k)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(raw)
}

// secretFixture plants every private item in the configs, and keys and hook
// commands in the log and a helper response as well.
func secretFixture(t *testing.T) Sources {
	t.Helper()
	src := fixture(t)
	write := func(p, c string) {
		if err := os.WriteFile(p, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(src.TunnelsDir, "work.conf"), "[Interface]\nPrivateKey = "+testPriv+
		"\nAddress = 10.66.66.2/32\nDNS = 10.66.66.1\nMTU = 1380\nPostUp = "+testHook+"\nPreDown = "+testHook2+"\n\n"+
		"[Peer]\nPublicKey = "+testPub+"\nPresharedKey = "+testPSK+"\nEndpoint = vpn.corp.example:51820\nAllowedIPs = 10.66.66.0/24\nPersistentKeepalive = 25\n"+
		"[Peer]\nPublicKey = "+privPub2+" # laptop\nEndpoint = other.corp.example:51820\nAllowedIPs = 10.77.0.0/16\n")
	write(filepath.Join(src.TunnelsDir, "work.meta.json"), `{"created_unix":1,"health_check":"on","latency_probe_target":"10.66.66.1","notes":"`+testNote+`"}`)
	write(filepath.Join(src.ConfigDir, "history.json"), testHistory)

	leak := []string{
		"running hook " + testHook,
		`time=x msg=hook cmd="` + strings.ReplaceAll(testHook, `"`, `\"`) + `"`,
		"down: " + testHook2,
		"bare " + testPriv + " " + testPSK + " " + testPub + " " + privPub2,
		"uapi public_key=" + hexKey(t, testPub),
		"uapi private_key=" + hexKey(t, testPriv),
		"preshared_key=" + hexKey(t, testPSK),
		"public_key=" + strayPub,
		`{"public_key":"` + strayPub + `"}`,
	}
	write(src.HelperLogPath, strings.Join(leak, "\n")+"\n")
	src.Helper = leakyHelper{text: strings.Join(leak, "; ")}
	return src
}

func assertAbsent(t *testing.T, files map[string]string, values map[string]string) {
	t.Helper()
	for name, content := range files {
		for what, v := range values {
			if strings.Contains(content, v) {
				t.Errorf("%s contains the %s:\n%s", name, what, content)
			}
		}
	}
}

func TestDefaultBundleIsPrivate(t *testing.T) {
	src := secretFixture(t)
	files, raw := buildZip(t, src)
	quoted, _ := json.Marshal(testHook)
	assertAbsent(t, files, map[string]string{
		"private key":                testPriv,
		"private key (hex)":          hexKey(t, testPriv),
		"preshared key":              testPSK,
		"preshared key (hex)":        hexKey(t, testPSK),
		"public key":                 testPub,
		"public key (hex)":           hexKey(t, testPub),
		"second public key":          privPub2,
		"unlisted public key":        strayPub,
		"hook command":               testHook,
		"hook command (quoted log)":  strings.ReplaceAll(testHook, `"`, `\"`),
		"hook command (JSON escape)": string(quoted[1 : len(quoted)-1]),
		"hook fragment":              "iptables",
		"second hook":                testHook2,
		"note":                       testNote,
		"history":                    "history-marker",
	})
	if bytes.Contains(raw, []byte(testPriv)) || bytes.Contains(raw, []byte(testPub)) {
		t.Error("raw zip bytes contain a key")
	}
	for name := range files {
		if strings.HasSuffix(name, ".conf") || strings.HasSuffix(name, ".meta.json") || name == "history.json" {
			t.Errorf("default bundle has %s", name)
		}
	}

	// Not vacuous: what stays is there.
	sum := files["tunnels/work.summary.txt"]
	for _, want := range []string{
		"Address: 10.66.66.2/32", "DNS: 10.66.66.1", "MTU: 1380", "peer 1", "peer 2",
		"Endpoint: vpn.corp.example:51820", "AllowedIPs: 10.77.0.0/16", "PersistentKeepalive: 25",
		"preshared key: yes", "preshared key: no", "hooks: PostUp, PreDown set",
		"health_check: on", "created_unix: 1", "latency_probe_target: 10.66.66.1",
	} {
		if !strings.Contains(sum, want) {
			t.Errorf("summary lacks %q:\n%s", want, sum)
		}
	}
	for _, name := range []string{"logs/helper.log", "status.json"} {
		if !strings.Contains(files[name], Redacted) {
			t.Errorf("%s was not exercised: %q", name, files[name])
		}
	}
	m := files["MANIFEST.txt"]
	for _, want := range []string{"Mode: default", "--full", "Wi-Fi names", "endpoints"} {
		if !strings.Contains(m, want) {
			t.Errorf("manifest lacks %q:\n%s", want, m)
		}
	}
}

func TestFullBundleIncludesPrivateItemsButNoKeys(t *testing.T) {
	src := secretFixture(t)
	src.IncludePrivate = true
	files, _ := buildZip(t, src)
	assertAbsent(t, files, map[string]string{
		"private key":         testPriv,
		"private key (hex)":   hexKey(t, testPriv),
		"preshared key":       testPSK,
		"preshared key (hex)": hexKey(t, testPSK),
	})
	conf := files["tunnels/work.conf"]
	for what, want := range map[string]string{"public key": testPub, "hook": testHook} {
		if !strings.Contains(conf, want) {
			t.Errorf("conf lacks the %s:\n%s", what, conf)
		}
		if !strings.Contains(files["logs/helper.log"], want) {
			t.Errorf("log lost the %s", what)
		}
	}
	if !strings.Contains(files["tunnels/work.meta.json"], testNote) {
		t.Error("meta lacks the note")
	}
	if files["history.json"] != testHistory {
		t.Errorf("history = %q", files["history.json"])
	}
	if !strings.Contains(files["MANIFEST.txt"], "Mode: full") {
		t.Errorf("manifest:\n%s", files["MANIFEST.txt"])
	}
}

// A file the parser rejects contributes nothing but is still scrubbed for.
func TestDefaultBundleUnparseableConfig(t *testing.T) {
	src := secretFixture(t)
	conf := "[Interface]\nPrivateKey = " + testPriv + "\nMTU = " + testHook2 + "\n# PostUp = " + testHook2 +
		"\n[Peer]\nPublicKey = " + testPub + "\nEndpoint = broken.corp.example:1\n"
	if err := os.WriteFile(filepath.Join(src.TunnelsDir, "work.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	files, _ := buildZip(t, src)
	assertAbsent(t, files, map[string]string{
		"private key": testPriv, "public key": testPub, "commented-out hook": testHook2,
		"config text": "broken.corp.example",
	})
	if _, ok := files["tunnels/work.summary.txt"]; ok {
		t.Error("an unparseable config must have no summary")
	}
	if !strings.Contains(files["MANIFEST.txt"], "could not be parsed") {
		t.Errorf("manifest:\n%s", files["MANIFEST.txt"])
	}
}

// An empty or tiny hook value must not be used as a replacement needle.
func TestShortHookDoesNotCorruptOtherEntries(t *testing.T) {
	src := fixture(t)
	conf := "[Interface]\nPrivateKey = " + testPriv + "\nPostUp = \nPreUp = :\n"
	if err := os.WriteFile(filepath.Join(src.TunnelsDir, "work.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	files, _ := buildZip(t, src)
	if files["config.json"] != `{"language":"en"}` {
		t.Errorf("config.json = %q", files["config.json"])
	}
}
