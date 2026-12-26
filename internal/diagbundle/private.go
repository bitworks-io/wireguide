package diagbundle

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/korjwl1/wireguide/internal/config"
	"github.com/korjwl1/wireguide/internal/storage"
)

// keyToken finds WireGuard keys inside a config value.
var keyToken = regexp.MustCompile(keyValue)

// minScrubLen is the shortest value scrubbed by its text alone. Anything
// shorter is no key and carries nothing private, and replacing it everywhere
// would destroy the other entries.
const minScrubLen = 4

// collectSecrets records a config's key values and hook commands so flush can
// scrub them from every entry. It reads line by line, independently of the
// parser, so a file that does not parse and commented-out lines count too.
func (b *builder) collectSecrets(conf string) {
	for _, line := range strings.Split(conf, "\n") {
		key, value, ok := strings.Cut(strings.TrimLeft(line, "#; \t"), "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "privatekey", "presharedkey":
			b.secrets = append(b.secrets, keyForms(value)...)
		case "publickey":
			b.publicKeys = append(b.publicKeys, keyForms(value)...)
		case "preup", "postup", "predown", "postdown":
			// The parser drops a trailing comment; a log may hold either.
			bare, _, _ := strings.Cut(value, "#")
			b.hooks = append(b.hooks, escapedForms(value)...)
			b.hooks = append(b.hooks, escapedForms(strings.TrimSpace(bare))...)
		}
	}
}

// keyForms lists the keys in a config value, each in base64 and in hex.
func keyForms(value string) []string {
	var out []string
	for _, k := range keyToken.FindAllString(value, -1) {
		out = append(out, k)
		if raw, err := base64.StdEncoding.DecodeString(k); err == nil {
			out = append(out, hex.EncodeToString(raw))
		}
	}
	return out
}

// escapedForms returns s as written and as it appears once quoted by the log
// handler, JSON-encoded, or both (a quoted log value inside a response).
func escapedForms(s string) []string {
	if len(s) < minScrubLen {
		return nil
	}
	unquote := func(q string) string { return q[1 : len(q)-1] }
	var out []string
	for _, form := range []string{s, unquote(strconv.Quote(s))} {
		out = append(out, form)
		for _, html := range []bool{true, false} {
			var buf strings.Builder
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(html)
			if enc.Encode(form) == nil {
				out = append(out, unquote(strings.TrimSuffix(buf.String(), "\n")))
			}
		}
	}
	return out
}

// scrubList is every value to replace in this bundle, longest first so a
// value that contains another is fully removed.
func (b *builder) scrubList() []string {
	list := append([]string(nil), b.secrets...)
	if !b.src.IncludePrivate {
		list = append(list, b.publicKeys...)
		list = append(list, b.hooks...)
	}
	sort.Slice(list, func(i, j int) bool { return len(list[i]) > len(list[j]) })
	return list
}

// addSummary writes what a default bundle says about one tunnel. Every line
// comes from a named field of the parsed config or its metadata: nothing is
// copied from the file text, so a field not listed here cannot leak.
func (b *builder) addSummary(name, conf string) {
	zipName := "tunnels/" + name + ".summary.txt"
	cfg, err := config.Parse(conf)
	if err != nil {
		// The parser's message can quote the offending line.
		b.note("%s: the config could not be parsed; nothing from it is included", zipName)
		return
	}
	var sb strings.Builder
	line := func(format string, a ...interface{}) { fmt.Fprintf(&sb, format+"\n", a...) }
	in := cfg.Interface
	line("Address: %s", strings.Join(in.Address, ", "))
	line("DNS: %s", strings.Join(in.DNS, ", "))
	line("MTU: %d", in.MTU)
	line("ListenPort: %d", in.ListenPort)
	for i, p := range cfg.Peers {
		psk := "no"
		if p.PresharedKey != "" {
			psk = "yes"
		}
		line("\npeer %d", i+1)
		line("  Endpoint: %s", p.Endpoint)
		line("  AllowedIPs: %s", strings.Join(p.AllowedIPs, ", "))
		line("  PersistentKeepalive: %d", p.PersistentKeepalive)
		line("  preshared key: %s", psk)
	}
	var hooks []string
	for _, h := range []struct{ name, cmd string }{
		{"PreUp", in.PreUp}, {"PostUp", in.PostUp}, {"PreDown", in.PreDown}, {"PostDown", in.PostDown},
	} {
		if h.cmd != "" {
			hooks = append(hooks, h.name)
		}
	}
	if len(hooks) > 0 {
		line("\nhooks: %s set", strings.Join(hooks, ", "))
	}
	b.summarizeMeta(&sb, name)
	b.add(zipName, []byte(sb.String()))
}

// summarizeMeta appends the tunnel's metadata, notes excluded.
func (b *builder) summarizeMeta(sb *strings.Builder, name string) {
	file := name + ".meta.json"
	path := filepath.Join(b.src.TunnelsDir, file)
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return
	}
	var meta storage.TunnelMeta
	var data []byte
	if err == nil && fi.Mode().IsRegular() {
		data, err = os.ReadFile(path)
	}
	// The decode error can quote the file, notes included.
	if err != nil || json.Unmarshal(data, &meta) != nil {
		b.note("tunnels/%s: could not be read", file)
		return
	}
	sb.WriteString("\n")
	if meta.PingHealth != nil {
		if j, err := json.Marshal(meta.PingHealth); err == nil {
			fmt.Fprintf(sb, "ping_health: %s\n", j)
		}
	}
	if meta.LatencyProbeTarget != "" {
		fmt.Fprintf(sb, "latency_probe_target: %s\n", meta.LatencyProbeTarget)
	}
	if meta.CreatedUnix != 0 {
		fmt.Fprintf(sb, "created_unix: %d\n", meta.CreatedUnix)
	}
	if meta.HealthCheck != "" {
		fmt.Fprintf(sb, "health_check: %s\n", meta.HealthCheck)
	}
}
