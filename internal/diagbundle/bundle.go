// Package diagbundle builds the support/diagnostics zip behind
// `wireguide ctl diag bundle` and Settings → "Export diagnostics…".
//
// The bundle is meant to be attached to a public bug report, so it is private
// by default (see Sources.IncludePrivate and private.go). In every mode it
// never contains private or preshared keys: any such value found in a tunnel
// .conf is scrubbed from every entry, as is anything assigned to a
// PrivateKey/PresharedKey field.
package diagbundle

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/korjwl1/wireguide/internal/diag"
	"github.com/korjwl1/wireguide/internal/ipc"
	"github.com/korjwl1/wireguide/internal/logrotate"
	"github.com/korjwl1/wireguide/internal/storage"
	"github.com/korjwl1/wireguide/internal/update"
)

const (
	// LogTailBytes is how much of the live helper log is included.
	LogTailBytes = 5 << 20
	// Redacted replaces key values in tunnel configs.
	Redacted = "<redacted>"

	// stderrTailBytes bounds the launchd stderr/panic log tail.
	stderrTailBytes = 256 << 10
	// cmdTimeout bounds every command the bundle runs.
	cmdTimeout = 10 * time.Second
)

// Caller is the slice of an IPC client the bundle needs; *ipc.Client
// satisfies it, and the GUI wraps its client holder.
type Caller interface {
	Call(method string, params interface{}, result interface{}) error
}

// Sources describes where the bundle's contents come from. Every field is
// optional; a missing or failing source is recorded in the bundle's
// manifest instead of failing the export.
type Sources struct {
	// ConfigDir holds config.json, history.json, tunnels/ (as storage.Paths).
	ConfigDir  string
	TunnelsDir string
	LogsDir    string
	// HelperLogPath is the helper's live log; rotated siblings are listed.
	HelperLogPath string
	// HelperStderrPath is the raw stdout/stderr capture (launchd on macOS,
	// the panic log on Windows); only its tail is included.
	HelperStderrPath string
	// IncludePrivate adds what the default bundle leaves out: the redacted
	// .conf files and .meta.json sidecars (notes included), history.json,
	// public keys and hook scripts. It never adds private or preshared keys.
	IncludePrivate bool
	// Helper is nil when no helper could be reached.
	Helper Caller
	// DNSLeak returns the DNS leak test result (any JSON-able value).
	DNSLeak func() (interface{}, error)
	// Run executes a read-only command; defaults to a 10 s os/exec.
	Run func(name string, args ...string) ([]byte, error)
	// Now is the clock (tests).
	Now func() time.Time
}

// DefaultSources fills Sources from the OS paths. helper may be nil.
func DefaultSources(helper Caller) (Sources, error) {
	paths, err := storage.GetPaths()
	if err != nil {
		return Sources{}, err
	}
	src := Sources{
		ConfigDir:  paths.ConfigDir,
		TunnelsDir: paths.TunnelsDir,
		LogsDir:    paths.LogsDir,
		Helper:     helper,
	}
	switch runtime.GOOS {
	case "darwin":
		src.HelperLogPath = logrotate.HelperLogPath
		src.HelperStderrPath = logrotate.HelperStderrPath
	case "windows":
		// Present only when the helper was started with WIREGUIDE_HELPER_STDERR=1.
		src.HelperLogPath = filepath.Join(paths.DataDir, logrotate.WindowsLogName)
		src.HelperStderrPath = filepath.Join(paths.DataDir, logrotate.WindowsPanicLogName)
	}
	src.DNSLeak = func() (interface{}, error) { return defaultDNSLeak(src) }
	return src, nil
}

func defaultDNSLeak(src Sources) (interface{}, error) {
	var perTunnel [][]string
	if src.Helper != nil && src.TunnelsDir != "" {
		var resp ipc.ActiveTunnelsResponse
		if err := src.Helper.Call(ipc.MethodActiveTunnels, nil, &resp); err == nil {
			store := storage.NewTunnelStore(src.TunnelsDir)
			for _, n := range resp.Names {
				if cfg, err := store.Load(n); err == nil && cfg != nil {
					perTunnel = append(perTunnel, cfg.Interface.DNS)
				}
			}
		}
	}
	ch := make(chan *diag.DNSLeakResult, 1)
	go func() { ch <- diag.RunDNSLeakTestForTunnels(perTunnel) }()
	select {
	case r := <-ch:
		return r, nil
	case <-time.After(30 * time.Second):
		return nil, fmt.Errorf("timed out after 30s")
	}
}

type builder struct {
	zw       *zip.Writer
	src      Sources
	now      time.Time
	secrets  []string
	manifest []string
	// publicKeys and hooks are scrubbed only from a default bundle.
	publicKeys []string
	hooks      []string
	// pending text entries are buffered so secrets discovered in the tunnel
	// configs can scrub them before anything is written.
	entries []entry
}

type entry struct {
	name string
	data []byte
}

// Build writes the diagnostics zip to w.
func Build(w io.Writer, src Sources) error {
	if src.Now == nil {
		src.Now = time.Now
	}
	if src.Run == nil {
		src.Run = runCommand
	}
	b := &builder{zw: zip.NewWriter(w), src: src, now: src.Now()}

	// Tunnel configs first: they define the secrets to scrub elsewhere.
	b.addTunnels()
	b.addVersions()
	b.addFile("config.json", filepath.Join(src.ConfigDir, "config.json"))
	if src.IncludePrivate {
		b.addFile("history.json", filepath.Join(src.ConfigDir, "history.json"))
	}
	b.addHelperLog()
	b.addGUILogs()
	b.addNetwork()
	b.addHelperSnapshot()
	b.addHelperJSON("helper-info.json", ipc.MethodHelperInfo, "1.11")
	b.addHelperJSON("firewall-status.json", ipc.MethodFirewallStatus, "1.10")
	b.addHelperJSON("status.json", ipc.MethodStatus, "1.0")
	b.addAutomation()
	b.addDNSLeak()

	b.add("MANIFEST.txt", []byte(b.manifestText()))
	return b.flush()
}

func (b *builder) add(name string, data []byte) {
	b.entries = append(b.entries, entry{name, data})
}

func (b *builder) note(format string, a ...interface{}) {
	b.manifest = append(b.manifest, fmt.Sprintf(format, a...))
}

func (b *builder) flush() error {
	secrets := b.scrubList()
	for _, e := range b.entries {
		data := e.data
		for _, s := range secrets {
			data = bytes.ReplaceAll(data, []byte(s), []byte(Redacted))
		}
		data = keyAssignment.ReplaceAll(data, []byte("${1}"+Redacted))
		if !b.src.IncludePrivate {
			data = publicKeyAssignment.ReplaceAll(data, []byte("${1}"+Redacted))
		}
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate, Modified: b.now}
		h.SetMode(0o600)
		fw, err := b.zw.CreateHeader(h)
		if err != nil {
			return err
		}
		if _, err := fw.Write(data); err != nil {
			return err
		}
	}
	return b.zw.Close()
}

func (b *builder) manifestText() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "WireGuide diagnostics bundle\ncreated: %s\n\n", b.now.UTC().Format(time.RFC3339))
	sb.WriteString("Private and preshared keys are never included.\n")
	sb.WriteString("Tunnel names, endpoints, addresses and the Wi-Fi names used in automation rules\n(config.json, automation-preview.json) and in logs ARE included, so review the\nfiles before sharing them.\n\n")
	if b.src.IncludePrivate {
		sb.WriteString("Mode: full. Also included: tunnel .conf files (keys replaced by " + Redacted + "),\npeer public keys, hook scripts (PreUp/PostUp/PreDown/PostDown), tunnel notes and\nconnection history (history.json).\n\n")
	} else {
		sb.WriteString("Mode: default. Left out: raw tunnel .conf files (tunnels/*.summary.txt lists\nselected fields instead), peer public keys, hook scripts (PreUp/PostUp/PreDown/\nPostDown), tunnel notes and connection history (history.json).\nTo include them, run `wireguide ctl diag bundle --full`, or tick the box next\nto the export button in Settings.\n\n")
	}
	sb.WriteString("Could not be collected, or incomplete:\n")
	if len(b.manifest) == 0 {
		sb.WriteString("  (nothing)\n")
	}
	for _, n := range b.manifest {
		sb.WriteString("  - " + n + "\n")
	}
	sb.WriteString("\nFiles:\n")
	for _, e := range b.entries {
		sb.WriteString("  " + e.name + "\n")
	}
	return sb.String()
}

// keyValue matches a WireGuard key in base64 (32 bytes: 43 characters plus
// one '=') or in the hex form of the userspace API.
const keyValue = `(?:[A-Za-z0-9+/]{43}=|[0-9A-Fa-f]{64})`

// keyAssignment matches a key assigned to a PrivateKey or PresharedKey field
// (config, JSON, UAPI or log syntax) even when it did not come from a tunnel
// config the bundle read. publicKeyAssignment is its public key counterpart,
// applied to default bundles only.
var (
	keyAssignment       = regexp.MustCompile(`(?i)((?:private|preshared)[_ -]?key[\\"']*\s*[=:]\s*[\\"']*)` + keyValue)
	publicKeyAssignment = regexp.MustCompile(`(?i)(public[_ -]?key[\\"']*\s*[=:]\s*[\\"']*)` + keyValue)
)

// --- tunnels ---

// RedactConfig replaces PrivateKey / PresharedKey values in a WireGuard
// config with "<redacted>" and returns the redacted text plus the removed
// secret values.
func RedactConfig(conf string) (string, []string) {
	var secrets []string
	lines := strings.Split(conf, "\n")
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		eq := strings.IndexByte(trim, '=')
		if eq <= 0 {
			continue
		}
		// A commented-out key ("# PrivateKey = ...") is still a secret.
		rawKey := trim[:eq]
		key := strings.TrimSpace(strings.TrimLeft(rawKey, "#; \t"))
		prefix := rawKey[:len(rawKey)-len(strings.TrimLeft(rawKey, "#; \t"))]
		if !strings.EqualFold(key, "PrivateKey") && !strings.EqualFold(key, "PresharedKey") {
			continue
		}
		val := strings.TrimSpace(trim[eq+1:])
		if val != "" {
			secrets = append(secrets, val)
		}
		lines[i] = prefix + key + " = " + Redacted
	}
	return strings.Join(lines, "\n"), secrets
}

func (b *builder) addTunnels() {
	if b.src.TunnelsDir == "" {
		return
	}
	des, err := os.ReadDir(b.src.TunnelsDir)
	if err != nil {
		b.note("tunnels: %v (their keys and hook commands could not be scrubbed from other files)", err)
		return
	}
	for _, de := range des {
		name := de.Name()
		isMeta := strings.HasSuffix(name, ".meta.json")
		isConf := strings.HasSuffix(name, ".conf")
		if !isMeta && !isConf {
			continue
		}
		// Regular files only: never follow a symlink out of the tunnels dir.
		if !de.Type().IsRegular() {
			b.note("tunnels/%s: not a regular file, not read", name)
			continue
		}
		if isMeta {
			// A default bundle takes selected fields into the summary instead.
			if b.src.IncludePrivate {
				b.addFile("tunnels/"+name, filepath.Join(b.src.TunnelsDir, name))
			}
			continue
		}
		data, err := os.ReadFile(filepath.Join(b.src.TunnelsDir, name))
		if err != nil {
			b.note("tunnels/%s: %v (its keys and hook commands could not be scrubbed from other files)", name, err)
			continue
		}
		b.collectSecrets(string(data))
		if b.src.IncludePrivate {
			red, secrets := RedactConfig(string(data))
			b.secrets = append(b.secrets, secrets...)
			b.add("tunnels/"+name, []byte(red))
			continue
		}
		_, secrets := RedactConfig(string(data))
		b.secrets = append(b.secrets, secrets...)
		b.addSummary(strings.TrimSuffix(name, ".conf"), string(data))
	}
}

// --- plain files and logs ---

func (b *builder) addFile(zipName, path string) {
	if path == "" {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		b.note("%s: %v", zipName, err)
		return
	}
	b.add(zipName, data)
}

func (b *builder) addHelperLog() {
	p := b.src.HelperLogPath
	var sb strings.Builder
	list := func(f string) {
		if fi, err := os.Stat(f); err == nil {
			fmt.Fprintf(&sb, "%s\t%d bytes\t%s\n", f, fi.Size(), fi.ModTime().UTC().Format(time.RFC3339))
		}
	}
	if p != "" {
		data, size, err := b.helperLogTail(ipc.HelperLogFileLog, p, LogTailBytes, "helper log")
		if err != nil {
			b.note("helper log: %v", err)
		} else {
			b.add("logs/helper.log", data)
			if size > LogTailBytes {
				b.note("helper log truncated to the last %d MB (file is %d bytes)", LogTailBytes>>20, size)
			}
		}
		list(p)
		for _, f := range logrotate.RotatedFiles(p, logrotate.HelperLogMaxFiles) {
			list(f)
		}
	}
	if st := b.src.HelperStderrPath; st != "" {
		list(st)
		data, _, err := b.helperLogTail(ipc.HelperLogFileStderr, st, stderrTailBytes, "helper stderr log")
		switch {
		case err == nil:
			b.add("logs/helper.stderr.log", data)
		case !errors.Is(err, os.ErrNotExist): // no panic log is the normal case
			b.note("helper stderr log: %v", err)
		}
	}
	if sb.Len() > 0 {
		b.add("logs/helper-log-files.txt", []byte(sb.String()))
	}
}

// helperLogTail returns the last max bytes of one helper log and the file's
// size. The log is root-only, so it comes from the helper when there is one;
// without a helper, or one that cannot serve it, the file is read directly.
// label names the log in manifest notes.
func (b *builder) helperLogTail(file, path string, max int64, label string) ([]byte, int64, error) {
	var rpcErr error
	if b.src.Helper != nil {
		data, size, changed, err := fetchHelperLog(b.src.Helper, file, max)
		if err == nil {
			if changed {
				b.note("%s: the file was rotated or shrank while being read; only the part read before that is included", label)
			}
			return data, size, nil
		}
		rpcErr = err
		var coded *ipc.Error
		if errors.As(err, &coded) && coded.Code == ipc.ErrCodeMethodNotFound {
			rpcErr = errors.New("a helper older than IPC 1.17 has no Diag.HelperLog")
		}
	}
	data, size, err := tailFile(path, max)
	if err != nil && rpcErr != nil {
		err = fmt.Errorf("%w (from the helper: %v)", err, rpcErr)
	}
	return data, size, err
}

// fetchHelperLog reads the last max bytes of a helper log over
// Diag.HelperLog, up to the size the first call reports. changed reports that
// the file shrank in between, which ends the read at the last whole line.
func fetchHelperLog(c Caller, file string, max int64) (data []byte, size int64, changed bool, err error) {
	get := func(offset int64) (r ipc.HelperLogResponse, err error) {
		err = c.Call(ipc.MethodDiagHelperLog, ipc.HelperLogRequest{File: file, Offset: offset}, &r)
		return r, err
	}
	// An offset past any end returns just the size.
	first, err := get(math.MaxInt64)
	if err != nil {
		return nil, 0, false, err
	}
	size = first.Size
	start := size - max
	if start < 0 {
		start = 0
	}
	for off := start; off < size; {
		r, err := get(off)
		if err != nil {
			return nil, size, false, err
		}
		// Every pass either advances off or stops, so this terminates.
		if r.Size < size || len(r.Data) == 0 {
			changed = true
			break
		}
		chunk := r.Data
		if int64(len(chunk)) > size-off {
			chunk = chunk[:size-off]
		}
		data = append(data, chunk...)
		off += int64(len(chunk))
	}
	// Never keep a partial line at a cut: half a key would not be scrubbed.
	if changed {
		data = data[:bytes.LastIndexByte(data, '\n')+1]
	}
	if start > 0 {
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			data = data[i+1:]
		}
	}
	return data, size, changed, nil
}

func (b *builder) addGUILogs() {
	if b.src.LogsDir == "" {
		return
	}
	des, err := os.ReadDir(b.src.LogsDir)
	if err != nil {
		return // no GUI log directory: nothing to include
	}
	for _, de := range des {
		if !de.Type().IsRegular() || !strings.HasSuffix(de.Name(), ".log") {
			continue
		}
		if tail, _, err := tailFile(filepath.Join(b.src.LogsDir, de.Name()), LogTailBytes); err == nil {
			b.add("logs/gui-"+de.Name(), tail)
		}
	}
}

// tailFile returns the last max bytes of path (starting on a line boundary
// when truncated) and the full file size.
func tailFile(path string, max int64) ([]byte, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	size := fi.Size()
	start := int64(0)
	if size > max {
		start = size - max
	}
	buf := make([]byte, size-start)
	if _, err := f.ReadAt(buf, start); err != nil && err != io.EOF {
		return nil, size, err
	}
	if start > 0 {
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			buf = buf[i+1:]
		}
	}
	return buf, size, nil
}

// --- network and system ---

func runCommand(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// command runs a read-only command and stores its output. A failure is
// recorded as text, in the manifest and in the file itself, never returned.
func (b *builder) command(zipName, name string, args ...string) {
	out, err := b.src.Run(name, args...)
	if err != nil {
		b.note("%s (%s): %v", zipName, name, err)
		out = append(out, []byte(fmt.Sprintf("\n(%s failed: %v)\n", name, err))...)
	}
	b.add(zipName, out)
}

func (b *builder) addNetwork() {
	switch runtime.GOOS {
	case "darwin":
		b.command("network/scutil-dns.txt", "scutil", "--dns")
		b.addDNSServersPerService()
		b.command("network/netstat-nr.txt", "netstat", "-nr")
	case "linux":
		b.command("network/resolvectl-status.txt", "resolvectl", "status")
		b.command("network/ip-route.txt", "ip", "route")
		b.command("network/ip-6-route.txt", "ip", "-6", "route")
	case "windows":
		b.command("network/netsh-dns.txt", "netsh", "interface", "ip", "show", "dns")
		b.command("network/route-print.txt", "route", "print")
	}
}

func (b *builder) addDNSServersPerService() {
	out, err := b.src.Run("networksetup", "-listallnetworkservices")
	if err != nil {
		b.note("network/networksetup-dns.txt: %v", err)
		b.add("network/networksetup-dns.txt", []byte(fmt.Sprintf("(networksetup -listallnetworkservices failed: %v)\n", err)))
		return
	}
	var sb strings.Builder
	for i, line := range strings.Split(string(out), "\n") {
		svc := strings.TrimSpace(line)
		if i == 0 && strings.HasPrefix(svc, "An asterisk") {
			continue
		}
		svc = strings.TrimPrefix(svc, "*")
		if svc == "" {
			continue
		}
		res, err := b.src.Run("networksetup", "-getdnsservers", svc)
		fmt.Fprintf(&sb, "== %s ==\n%s", svc, res)
		if err != nil {
			fmt.Fprintf(&sb, "(error: %v)\n", err)
		}
		if !bytes.HasSuffix(res, []byte("\n")) {
			sb.WriteString("\n")
		}
	}
	b.add("network/networksetup-dns.txt", []byte(sb.String()))
}

func (b *builder) addVersions() {
	var sb strings.Builder
	fmt.Fprintf(&sb, "app: %s\n", update.CurrentVersion())
	fmt.Fprintf(&sb, "protocol: %s\n", ipc.ProtocolVersion)
	fmt.Fprintf(&sb, "go: %s %s/%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	if b.src.Helper != nil {
		var ping ipc.PingResponse
		if err := b.src.Helper.Call(ipc.MethodPing, nil, &ping); err != nil {
			fmt.Fprintf(&sb, "helper: unreachable (%v)\n", err)
		} else {
			fmt.Fprintf(&sb, "helper: %s (protocol %s, pid %d)\n", ping.AppVersion, ping.Version, ping.PID)
		}
	} else {
		sb.WriteString("helper: not contacted\n")
	}
	var osName string
	var osCmd []string
	switch runtime.GOOS {
	case "darwin":
		osName, osCmd = "macOS", []string{"sw_vers"}
	case "linux":
		osName, osCmd = "kernel", []string{"uname", "-a"}
	case "windows":
		osName, osCmd = "Windows", []string{"cmd", "/c", "ver"}
	}
	if osCmd != nil {
		if out, err := b.src.Run(osCmd[0], osCmd[1:]...); err == nil {
			sb.WriteString(osName + ":\n" + string(out))
		} else {
			fmt.Fprintf(&sb, "%s: unavailable (%v)\n", osName, err)
		}
	}
	b.add("versions.txt", []byte(sb.String()))
}

func (b *builder) addHelperSnapshot() {
	const file = "network/firewall-rules.txt"
	if b.src.Helper == nil {
		b.note("%s: helper not reachable", file)
		return
	}
	var snap ipc.DiagSnapshotResponse
	if err := b.src.Helper.Call(ipc.MethodDiagSnapshot, nil, &snap); err != nil {
		b.note("%s: unavailable (%v)", file, err)
		b.add(file, []byte(fmt.Sprintf("unavailable: %v\n(a helper older than IPC 1.9 has no Diag.Snapshot)\n", err)))
		return
	}
	var sb strings.Builder
	for _, r := range snap.Rulesets {
		fmt.Fprintf(&sb, "### %s %q\n%s\n", r.Kind, r.Name, r.Rules)
		if r.Error != "" {
			fmt.Fprintf(&sb, "(error: %s)\n", r.Error)
		}
		sb.WriteString("\n")
	}
	if len(snap.Rulesets) == 0 {
		sb.WriteString("(no WireGuide firewall rulesets reported on this platform)\n")
	}
	b.add(file, []byte(sb.String()))
}

// addHelperJSON records a read-only helper method's response as indented
// JSON. A helper that predates the method (older than IPC minMinor) answers
// method-not-found; that, like any other failure, is only noted in the
// manifest.
func (b *builder) addHelperJSON(name, method, minMinor string) {
	if b.src.Helper == nil {
		b.note("%s: helper not reachable", name)
		return
	}
	var raw json.RawMessage
	if err := b.src.Helper.Call(method, nil, &raw); err != nil {
		var coded *ipc.Error
		if errors.As(err, &coded) && coded.Code == ipc.ErrCodeMethodNotFound {
			b.note("%s: unavailable (a helper older than IPC %s has no %s)", name, minMinor, method)
			return
		}
		b.note("%s: %v", name, err)
		return
	}
	b.addJSON(name, raw)
}

func (b *builder) addAutomation() {
	if b.src.Helper == nil {
		b.note("automation-preview.json: helper not reachable")
		return
	}
	var raw json.RawMessage
	if err := b.src.Helper.Call(ipc.MethodAutomationPreview, nil, &raw); err != nil {
		b.note("automation-preview.json: %v", err)
		return
	}
	b.addJSON("automation-preview.json", raw)
}

func (b *builder) addDNSLeak() {
	if b.src.DNSLeak == nil {
		return
	}
	v, err := b.src.DNSLeak()
	if err != nil {
		b.note("dns-leak.json: %v", err)
		return
	}
	data, err := json.Marshal(v)
	if err != nil {
		b.note("dns-leak.json: %v", err)
		return
	}
	b.addJSON("dns-leak.json", data)
}

func (b *builder) addJSON(name string, raw []byte) {
	var out bytes.Buffer
	if err := json.Indent(&out, raw, "", "  "); err != nil {
		b.add(name, raw)
		return
	}
	b.add(name, out.Bytes())
}
