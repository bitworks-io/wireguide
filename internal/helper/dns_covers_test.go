package helper

import (
	"runtime"
	"testing"

	"github.com/korjwl1/wireguide/internal/domain"
	"github.com/korjwl1/wireguide/internal/firewall"
)

// "DNS protected" needs every resolver of the tunnel in the effective permit
// set, not just one.
func TestCoversNeedsEveryResolver(t *testing.T) {
	cfg := func(dns ...string) *domain.WireGuardConfig {
		return &domain.WireGuardConfig{Name: "home-vpn", Interface: domain.InterfaceConfig{DNS: dns}}
	}
	pinned := firewall.DNSAllow{Interface: "utun4", Servers: []string{"10.66.66.1"}}
	both := firewall.DNSAllow{Interface: "utun4", Servers: []string{"10.66.66.1", "10.66.66.2"}}
	unpinned := firewall.DNSAllow{Servers: []string{"10.66.66.2"}}
	covers := func(allow []firewall.DNSAllow, killSwitch bool, c *domain.WireGuardConfig) bool {
		h := &Helper{
			dnsProtectionWanted: true,
			fwView:              fwStatusView{dnsActive: true, dnsAllow: allow, ksActive: killSwitch},
		}
		return h.dnsStatusSnapshot().covers(c)
	}
	two := cfg("10.66.66.1", "10.66.66.2", "corp.example")
	if !covers([]firewall.DNSAllow{both}, false, two) {
		t.Error("2 of 2 permitted must be covered")
	}
	if covers([]firewall.DNSAllow{pinned}, false, two) {
		t.Error("1 of 2 permitted must not be covered")
	}
	if covers(nil, false, two) {
		t.Error("none permitted must not be covered")
	}
	if covers([]firewall.DNSAllow{both}, false, cfg("corp.example")) {
		t.Error("no resolver must not be covered")
	}
	mixed := []firewall.DNSAllow{pinned, unpinned}
	if !covers(mixed, false, two) {
		t.Error("an unpinned permit counts without the kill switch")
	}
	// With the kill switch on, macOS and Windows drop the unpinned permit;
	// Linux keeps it.
	if got, want := covers(mixed, true, two), runtime.GOOS == "linux"; got != want {
		t.Errorf("kill switch with an unpinned permit: covered = %v, want %v", got, want)
	}
}
