package diag

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/korjwl1/wireguide/internal/domain"
	"github.com/korjwl1/wireguide/internal/network"
	"github.com/korjwl1/wireguide/internal/sysexec"
)

// Verify row statuses.
const (
	StatusGreen = "green"
	StatusAmber = "amber"
	StatusRed   = "red"
)

// Check identifiers (stable; the GUI maps them to localised labels).
const (
	CheckHandshake = "handshake"
	CheckRoute     = "route"
	CheckResolver  = "resolver"
	CheckPing      = "ping"
	CheckResolve   = "resolve"
)

// maxRouteRows caps per-AllowedIP route rows so a config with hundreds of
// prefixes does not run hundreds of subprocesses.
const maxRouteRows = 8

// handshakeFreshSeconds is the age above which a handshake is "stale". A
// healthy tunnel re-handshakes about every two minutes under traffic.
const handshakeFreshSeconds = 180

// VerifyRow is one line of the post-connect verification.
type VerifyRow struct {
	Check  string `json:"check"`
	Status string `json:"status"` // green | amber | red
	Detail string `json:"detail"` // English; used by the CLI and JSON
	// DetailKey/DetailParams let the GUI render a localised detail. Rows
	// whose detail is language-neutral (addresses, timings) leave them empty.
	DetailKey    string            `json:"detail_key,omitempty"`
	DetailParams map[string]string `json:"detail_params,omitempty"`
	Hint         string            `json:"hint,omitempty"`     // English one-line fix hint (CLI)
	HintKey      string            `json:"hint_key,omitempty"` // stable id for localised hint text
}

// VerifyInput describes the tunnel to verify. Everything is read-only.
type VerifyInput struct {
	Tunnel        string
	Interface     string   // OS interface name (utunN / wgN)
	Connected     bool     // tunnel is up per the helper
	LastHandshake string   // formatted age from the helper ("5s", "2m 10s"); "" = never
	AllowedIPs    []string // all peers' AllowedIPs
	DNS           []string // [Interface] DNS= entries
	Table         string   // [Interface] Table= ("off" = no routes installed)
	PingHost      string   // optional, user chosen
	ResolveName   string   // optional, user chosen
}

// NewVerifyInput builds the config-derived part of a VerifyInput (AllowedIPs,
// DNS= and Table=). The GUI and the CLI both use it so neither can forget a
// field; the caller fills in the live state (Connected, Interface,
// LastHandshake) and the optional probe targets.
func NewVerifyInput(tunnel string, cfg *domain.WireGuardConfig) VerifyInput {
	in := VerifyInput{Tunnel: tunnel}
	if cfg == nil {
		return in
	}
	in.DNS = cfg.Interface.DNS
	in.Table = cfg.Interface.Table
	for _, p := range cfg.Peers {
		in.AllowedIPs = append(in.AllowedIPs, p.AllowedIPs...)
	}
	return in
}

// ApplyStatus fills the live state (Connected, Interface, LastHandshake) from
// the helper's status, preferring the per-tunnel rows and falling back to the
// aggregate for single-tunnel helpers.
func (in *VerifyInput) ApplyStatus(st domain.ConnectionStatus) {
	rows := st.Tunnels
	if len(rows) == 0 {
		rows = []domain.ConnectionStatus{st}
	}
	for _, r := range rows {
		if r.TunnelName == in.Tunnel && r.State == domain.StateConnected {
			in.Connected, in.Interface, in.LastHandshake = true, r.InterfaceName, r.LastHandshake
		}
	}
}

// verifyDeps are the seams for tests.
type verifyDeps struct {
	goos       string
	run        func(ctx context.Context, name string, args ...string) ([]byte, error)
	localAddrs func() []*net.IPNet // physical interface addresses (helper's LAN-overlap input)
	resolve    func(ctx context.Context, name string) *ResolveResult
	resolvers  func(ctx context.Context) ([]scutilResolver, error) // macOS resolver configuration
	ping       func(ctx context.Context, host string) (float64, error)
}

func defaultVerifyDeps() verifyDeps {
	return verifyDeps{
		goos:       runtime.GOOS,
		run:        runCmd,
		localAddrs: network.LocalPhysicalAddrs,
		resolve:    Resolve,
		resolvers:  readScutilDNS,
		ping:       pingOnce,
	}
}

func runCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	sysexec.Hide(cmd)
	return cmd.CombinedOutput()
}

// withDetail attaches a localisable detail key and params to a row.
func withDetail(r VerifyRow, key string, params map[string]string) VerifyRow {
	r.DetailKey, r.DetailParams = key, params
	return r
}

// Verify runs the post-connect checks. It is manual-only (never call it on
// the connect path) and every probe is bounded by ProbeTimeout.
func Verify(ctx context.Context, in VerifyInput) []VerifyRow {
	return verifyWith(ctx, defaultVerifyDeps(), in)
}

func verifyWith(ctx context.Context, d verifyDeps, in VerifyInput) []VerifyRow {
	var rows []VerifyRow
	if !in.Connected {
		return []VerifyRow{withDetail(VerifyRow{Check: CheckHandshake, Status: StatusRed, Detail: "tunnel is not connected",
			Hint: "Connect the tunnel first.", HintKey: "not_connected"}, "not_connected", nil)}
	}
	rows = append(rows, handshakeRow(in.LastHandshake))
	rows = append(rows, d.routeRows(ctx, in)...)
	rows = append(rows, d.resolverRows(ctx, in)...)

	if h := strings.TrimSpace(in.PingHost); h != "" {
		rows = append(rows, d.pingRow(ctx, h))
	}
	if n := strings.TrimSpace(in.ResolveName); n != "" {
		rows = append(rows, d.resolveRow(ctx, in, n))
	}
	return rows
}

// parseAgeSeconds parses domain.FormatDuration output ("1h 2m 3s"). ok is
// false for an empty or unparseable string.
func parseAgeSeconds(s string) (int, bool) {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return 0, false
	}
	total := 0
	for _, f := range fields {
		if len(f) < 2 {
			return 0, false
		}
		n, err := strconv.Atoi(f[:len(f)-1])
		if err != nil {
			return 0, false
		}
		switch f[len(f)-1] {
		case 'h':
			total += n * 3600
		case 'm':
			total += n * 60
		case 's':
			total += n
		default:
			return 0, false
		}
	}
	return total, true
}

func handshakeRow(age string) VerifyRow {
	secs, ok := parseAgeSeconds(age)
	switch {
	case !ok:
		return withDetail(VerifyRow{Check: CheckHandshake, Status: StatusRed, Detail: "no handshake yet",
			Hint: "Check the endpoint, keys and firewall; the peer has not answered.", HintKey: "handshake_none"}, "handshake_none", nil)
	case secs > handshakeFreshSeconds:
		return withDetail(VerifyRow{Check: CheckHandshake, Status: StatusAmber, Detail: "last handshake " + age + " ago",
			Hint: "Idle tunnels re-handshake only with traffic or PersistentKeepalive.", HintKey: "handshake_old"},
			"handshake_age", map[string]string{"age": age})
	}
	return withDetail(VerifyRow{Check: CheckHandshake, Status: StatusGreen, Detail: "last handshake " + age + " ago"},
		"handshake_age", map[string]string{"age": age})
}

// --- routes ---

// probeIP picks an address inside cidr to ask the routing table about.
func probeIP(c *net.IPNet) net.IP {
	ones, bits := c.Mask.Size()
	if ones == 0 {
		if bits == 32 {
			return net.ParseIP("1.1.1.1")
		}
		return net.ParseIP("2606:4700:4700::1111")
	}
	ip := append(net.IP(nil), c.IP...)
	if ones < bits {
		for i := len(ip) - 1; i >= 0; i-- {
			ip[i]++
			if ip[i] != 0 {
				break
			}
		}
	}
	return ip
}

var (
	darwinIfaceRe = regexp.MustCompile(`(?m)^\s*interface:\s*(\S+)`)
	linuxDevRe    = regexp.MustCompile(`\bdev\s+(\S+)`)
)

// routeIface asks the OS which interface carries cidr. It mirrors the
// helper's own check: on macOS `route -n get <cidr>` returns the exact
// prefix entry when one exists and falls back to the default route when it
// does not, so a missing route shows up as another interface. Probing a
// host address inside the prefix instead would be answered by any more
// specific local route (a narrower connected LAN) and give a false verdict.
func (d verifyDeps) routeIface(ctx context.Context, cidr *net.IPNet) (iface string, err error) {
	ones, _ := cidr.Mask.Size()
	switch d.goos {
	case "darwin":
		fam := "-inet"
		if cidr.IP.To4() == nil {
			fam = "-inet6"
		}
		target := cidr.String()
		if ones == 0 {
			// Default-route prefixes are installed as two /1 halves.
			target = probeIP(cidr).String()
		}
		out, err := d.run(ctx, "route", "-n", "get", fam, target)
		if err != nil {
			return "", err
		}
		if m := darwinIfaceRe.FindStringSubmatch(string(out)); m != nil {
			return m[1], nil
		}
		return "", fmt.Errorf("no interface in route output")
	case "linux":
		if ones > 0 {
			// Exact prefix first; empty output means no such route.
			out, err := d.run(ctx, "ip", "route", "show", "exact", cidr.String())
			if err == nil {
				if m := linuxDevRe.FindStringSubmatch(string(out)); m != nil {
					return m[1], nil
				}
			}
		}
		out, err := d.run(ctx, "ip", "route", "get", probeIP(cidr).String())
		if err != nil {
			return "", err
		}
		if m := linuxDevRe.FindStringSubmatch(string(out)); m != nil {
			return m[1], nil
		}
		return "", fmt.Errorf("no device in route output")
	}
	return "", fmt.Errorf("unsupported platform")
}

// routesOff reports Table = off: WireGuide installs no routes at all.
func routesOff(table string) bool {
	return strings.EqualFold(strings.TrimSpace(table), "off")
}

// customRouteTable reports a Linux Table = <N>: WireGuide installs the routes
// into table N, which the main-table lookups below cannot see. Only a
// full-tunnel (/0) config also gets a policy rule selecting that table; for
// other prefixes the user has to add one. macOS ignores numeric tables.
func (d verifyDeps) customRouteTable(table string) bool {
	t := strings.ToLower(strings.TrimSpace(table))
	return d.goos == "linux" && t != "" && t != "off" && t != "auto" && t != "main" && t != "254"
}

func (d verifyDeps) routeRows(ctx context.Context, in VerifyInput) []VerifyRow {
	if d.goos != "darwin" && d.goos != "linux" {
		return []VerifyRow{withDetail(VerifyRow{Check: CheckRoute, Status: StatusAmber, Detail: "not checked on this platform"},
			"route_unsupported", nil)}
	}
	tbl := strings.TrimSpace(in.Table)
	if routesOff(tbl) {
		return []VerifyRow{withDetail(VerifyRow{Check: CheckRoute, Status: StatusAmber,
			Detail: fmt.Sprintf("routes not managed by WireGuide (Table = %s)", tbl),
			Hint:   "Table = off, so WireGuide installs no routes; add them yourself.", HintKey: "route_unmanaged"},
			"route_unmanaged", map[string]string{"table": tbl})}
	}
	if d.customRouteTable(tbl) {
		return []VerifyRow{withDetail(VerifyRow{Check: CheckRoute, Status: StatusAmber,
			Detail: fmt.Sprintf("routes are installed in table %s (not checked)", tbl),
			Hint: "WireGuide adds the ip rule that selects this table only for full-tunnel (0.0.0.0/0) configs; " +
				"otherwise add one yourself, e.g. ip rule add to <prefix> table <N>.", HintKey: "route_table"},
			"route_table", map[string]string{"table": tbl})}
	}
	var locals []*net.IPNet
	if d.goos == "darwin" && d.localAddrs != nil {
		locals = d.localAddrs()
	}
	var rows []VerifyRow
	seen := map[string]bool{}
	checked := 0
	skipped := 0
	for _, raw := range in.AllowedIPs {
		raw = strings.TrimSpace(raw)
		_, cidr, err := net.ParseCIDR(raw)
		if err != nil || seen[cidr.String()] {
			continue
		}
		seen[cidr.String()] = true
		if checked >= maxRouteRows {
			skipped++
			continue
		}
		checked++
		cs := cidr.String()
		// Overlapping the LAN does not stop the route being installed (it
		// is only flagged for the user), so check it like any other prefix.
		var overlap net.IP
		if d.goos == "darwin" {
			overlap, _ = network.LocalNetworkOverlapIn(cs, locals)
		}
		cctx, cancel := context.WithTimeout(ctx, ProbeTimeout)
		iface, err := d.routeIface(cctx, cidr)
		cancel()
		switch {
		case err != nil:
			rows = append(rows, withDetail(VerifyRow{Check: CheckRoute, Status: StatusRed,
				Detail: fmt.Sprintf("%s: no route (%v)", cs, err),
				Hint:   "The route was not installed; reconnect the tunnel.", HintKey: "route_missing"},
				"route_missing", map[string]string{"cidr": cs, "err": err.Error()}))
		case iface != in.Interface:
			rows = append(rows, withDetail(VerifyRow{Check: CheckRoute, Status: StatusRed,
				Detail: fmt.Sprintf("%s: routed via %s, not %s", cs, iface, in.Interface),
				Hint:   "Another interface or VPN owns this prefix.", HintKey: "route_other"},
				"route_other", map[string]string{"cidr": cs, "iface": iface, "tunnel_iface": in.Interface}))
		default:
			if overlap != nil {
				rows = append(rows, withDetail(VerifyRow{Check: CheckRoute, Status: StatusAmber,
					Detail:  fmt.Sprintf("%s via %s: this range overlaps your LAN (%s) and is routed into the tunnel", cs, iface, overlap),
					Hint:    "Hosts on the local network in this range are reached through the tunnel, not directly.",
					HintKey: "route_overlap"}, "route_overlap", map[string]string{"cidr": cs, "iface": iface, "addr": overlap.String()}))
				continue
			}
			rows = append(rows, withDetail(VerifyRow{Check: CheckRoute, Status: StatusGreen,
				Detail: fmt.Sprintf("%s via %s", cs, iface)},
				"route_ok", map[string]string{"cidr": cs, "iface": iface}))
		}
	}
	if skipped > 0 {
		rows = append(rows, withDetail(VerifyRow{Check: CheckRoute, Status: StatusAmber,
			Detail: fmt.Sprintf("%d more prefixes not checked", skipped)},
			"route_more", map[string]string{"n": strconv.Itoa(skipped)}))
	}
	return rows
}

// --- DNS resolver registration ---

func ipInAllowed(ip string, allowed []string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, a := range allowed {
		if _, c, err := net.ParseCIDR(strings.TrimSpace(a)); err == nil && c.Contains(p) {
			return true
		}
	}
	return false
}

func (d verifyDeps) resolverRows(ctx context.Context, in VerifyInput) []VerifyRow {
	mode := DNSModeOf(in.DNS)
	if mode.Mode != DNSModeSplit {
		return nil
	}
	if d.goos != "darwin" {
		return []VerifyRow{withDetail(VerifyRow{Check: CheckResolver, Status: StatusAmber, Detail: "split DNS not checked on this platform"},
			"resolver_unsupported", nil)}
	}
	cctx, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	blocks, err := d.resolvers(cctx)
	if err != nil {
		return []VerifyRow{withDetail(VerifyRow{Check: CheckResolver, Status: StatusAmber, Detail: fmt.Sprintf("reading the DNS configuration failed: %v", err)},
			"resolver_scutil_failed", map[string]string{"err": err.Error()})}
	}
	var rows []VerifyRow
	for _, c := range splitDomainChecks(blocks, []domain.DNSEntries{domain.ParseDNSEntries(in.DNS)}) {
		label := c.Label()
		switch c.State() {
		case DomainAbsent:
			rows = append(rows, withDetail(VerifyRow{Check: CheckResolver, Status: StatusRed,
				Detail: fmt.Sprintf("%s: no supplemental resolver registered", label),
				Hint:   "Reconnect the tunnel; the system did not accept the resolver.", HintKey: "resolver_missing"},
				"resolver_missing", map[string]string{"domain": label}))
		case DomainMDNS:
			rows = append(rows, withDetail(VerifyRow{Check: CheckResolver, Status: StatusRed,
				Detail: fmt.Sprintf("%s: answered by multicast DNS (mDNS), not this tunnel's DNS servers", label),
				Hint:   "Multicast DNS serves this domain, so the tunnel's DNS servers are never asked; use another domain.", HintKey: "resolver_mdns"},
				"resolver_mdns", map[string]string{"domain": label}))
		case DomainOther:
			rows = append(rows, withDetail(VerifyRow{Check: CheckResolver, Status: StatusRed,
				Detail: fmt.Sprintf("%s -> %s: not one of this tunnel's DNS servers", label, c.Resolver),
				Hint:   "Another resolver is registered for this domain; disconnect the tunnel or app that owns it.", HintKey: "resolver_mismatch"},
				"resolver_mismatch", map[string]string{"domain": label, "resolver": c.Resolver}))
		default: // DomainRegistered
			if !ipInAllowed(c.Resolver, in.AllowedIPs) {
				rows = append(rows, withDetail(VerifyRow{Check: CheckResolver, Status: StatusAmber,
					Detail: fmt.Sprintf("%s -> %s: resolver reached over the local network, not the tunnel", label, c.Resolver),
					Hint:   "Add the resolver address to AllowedIPs so queries travel through the tunnel.", HintKey: "resolver_outside"},
					"resolver_outside", map[string]string{"domain": label, "resolver": c.Resolver}))
				continue
			}
			rows = append(rows, VerifyRow{Check: CheckResolver, Status: StatusGreen,
				Detail: fmt.Sprintf("%s -> %s", label, c.Resolver)})
		}
	}
	return rows
}

// --- ping / resolve ---

// pingOnce sends one echo request, bounded by ProbeTimeout. The RTT is read
// with the locale-agnostic parsers shared with PingEndpoint, since Windows
// ping.exe prints its output in the system language.
func pingOnce(ctx context.Context, host string) (float64, error) {
	if !validHostname(host) {
		return 0, fmt.Errorf("invalid host")
	}
	cctx, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	var out []byte
	var err error
	ip := net.ParseIP(host)
	v6 := ip != nil && ip.To4() == nil
	switch runtime.GOOS {
	case "windows":
		out, err = runCmd(cctx, "ping", "-n", "1", "-w", "3000", host)
	case "darwin":
		if v6 {
			// BSD ping on macOS is IPv4-only; ping6 handles IPv6 literals.
			out, err = runCmd(cctx, "ping6", "-c", "1", host)
		} else {
			out, err = runCmd(cctx, "ping", "-c", "1", "-W", "3000", host)
		}
	default:
		out, err = runCmd(cctx, "ping", "-c", "1", "-W", "3", host)
	}
	if ms := parsePingLatency(string(out)); ms > 0 {
		return ms, nil
	}
	if ms := parseIndividualPingTimes(string(out)); ms > 0 {
		return ms, nil
	}
	if err == nil {
		err = fmt.Errorf("no reply")
	}
	return 0, err
}

func (d verifyDeps) pingRow(ctx context.Context, host string) VerifyRow {
	ms, err := d.ping(ctx, host)
	if err != nil {
		return withDetail(VerifyRow{Check: CheckPing, Status: StatusRed, Detail: host + ": no reply",
			Hint: "The host is down, filtered, or not routed through the tunnel.", HintKey: "ping_failed"},
			"ping_none", map[string]string{"host": host})
	}
	return withDetail(VerifyRow{Check: CheckPing, Status: StatusGreen, Detail: fmt.Sprintf("%s: %.1f ms", host, ms)},
		"ping_ok", map[string]string{"host": host, "ms": fmt.Sprintf("%.1f", ms)})
}

// resolveParams are the detail params shared by every resolve row. The
// resolver and match_domain params let the GUI render the localised "routed to"
// text itself (the {via} placeholder of the resolve detail keys).
func resolveParams(r *ResolveResult, extra map[string]string) map[string]string {
	p := map[string]string{"name": r.Name}
	if r.Resolver != "" {
		p["resolver"] = r.Resolver
	}
	if r.MatchDomain != "" {
		p["match_domain"] = r.MatchDomain
	}
	for k, v := range extra {
		p[k] = v
	}
	return p
}

func (d verifyDeps) resolveRow(ctx context.Context, in VerifyInput, name string) VerifyRow {
	r := d.resolve(ctx, name)
	ms := fmt.Sprintf("%.0f", r.DurationMs)
	addrs := strings.Join(r.Addrs, ", ")
	switch {
	case r.ErrorCode == ResolveErrNotFound:
		return withDetail(VerifyRow{Check: CheckResolve, Status: StatusRed,
			Detail: fmt.Sprintf("%s: no addresses found (%s ms)%s", r.Name, ms, viaResolver(r)),
			Hint:   "The lookup returned no addresses for this name; check the ~domain and the resolver.", HintKey: "resolve_nxdomain"},
			"resolve_nxdomain", resolveParams(r, map[string]string{"ms": ms}))
	case r.ErrorCode == ResolveErrTimeout:
		return withDetail(VerifyRow{Check: CheckResolve, Status: StatusRed,
			Detail: fmt.Sprintf("%s: %s%s", r.Name, r.Error, viaResolver(r)),
			Hint:   "No answer in time; the resolver may be unreachable through the tunnel.", HintKey: "resolve_timeout"},
			"resolve_timeout", resolveParams(r, map[string]string{"s": strconv.Itoa(int(ProbeTimeout / time.Second))}))
	case r.Error != "":
		return withDetail(VerifyRow{Check: CheckResolve, Status: StatusRed,
			Detail: fmt.Sprintf("%s: %s%s", r.Name, r.Error, viaResolver(r)),
			Hint:   "The name did not resolve; check the resolver and routes.", HintKey: "resolve_failed"},
			"resolve_failed", resolveParams(r, map[string]string{"err": r.Error}))
	case r.Resolver != "" && tunnelOwnsResolver(in, r) && !ipInAllowed(r.Resolver, in.AllowedIPs):
		return withDetail(VerifyRow{Check: CheckResolve, Status: StatusAmber,
			Detail: fmt.Sprintf("%s -> %s (%s ms)%s: resolver reached over the local network, not the tunnel",
				r.Name, addrs, ms, viaResolver(r)),
			Hint: "Add the resolver address to AllowedIPs so queries travel through the tunnel.", HintKey: "resolver_outside"},
			"resolve_outside", resolveParams(r, map[string]string{"addrs": addrs, "ms": ms}))
	}
	return withDetail(VerifyRow{Check: CheckResolve, Status: StatusGreen,
		Detail: fmt.Sprintf("%s -> %s (%s ms)%s", r.Name, addrs, ms, viaResolver(r))},
		"resolve_ok", resolveParams(r, map[string]string{"addrs": addrs, "ms": ms}))
}

func viaResolver(r *ResolveResult) string {
	if r.Resolver == "" {
		return ""
	}
	if r.MatchDomain != "" {
		return fmt.Sprintf(" routed to %s (~%s)", r.Resolver, r.MatchDomain)
	}
	return " routed to " + r.Resolver
}

// tunnelOwnsResolver reports whether the resolver the name is routed to
// belongs to this tunnel: it matched one of the tunnel's ~domains or is one
// of its DNS servers. In split mode every other name legitimately uses the system
// resolver, so being outside AllowedIPs is only a problem for tunnel-owned
// resolvers.
func tunnelOwnsResolver(in VerifyInput, r *ResolveResult) bool {
	m := DNSModeOf(in.DNS)
	if m.Mode != DNSModeSplit {
		return false
	}
	md := strings.TrimSuffix(strings.ToLower(r.MatchDomain), ".")
	if md != "" {
		for _, d := range m.Domains {
			if strings.TrimSuffix(strings.ToLower(d), ".") == md {
				return true
			}
		}
	}
	for _, sv := range m.Servers {
		if sv == r.Resolver {
			return true
		}
	}
	return false
}
