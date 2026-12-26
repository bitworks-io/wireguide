package helper

import (
	"slices"
	"testing"

	"github.com/korjwl1/wireguide/internal/firewall"
	"github.com/korjwl1/wireguide/internal/tunnel"
)

// startupFW fakes the parts of a backend that startup recovery may touch. Any
// other call panics on the nil embedded interface.
type startupFW struct {
	firewall.FirewallManager
	journal, recovered bool
	readBacks          int
}

func (f *startupFW) HasRecoveryJournal() bool { return f.journal }
func (f *startupFW) ReadBack() (firewall.Readback, error) {
	f.readBacks++
	return firewall.Readback{RulesLoaded: true}, nil
}

// RecoverFromCrash removes the journal, as the macOS backend does.
func (f *startupFW) RecoverFromCrash() bool {
	f.journal = false
	return f.recovered
}

// A clean start reports success from the firewall recovery too; that alone
// must produce no notice, and no rules are read.
func TestRecoverAtStartupCleanStart(t *testing.T) {
	fw := &startupFW{recovered: true}
	if got := recoverAtStartup(fw, func() tunnel.RecoveryReport { return tunnel.RecoveryReport{} }); got != nil {
		t.Fatalf("recovery = %+v, want none", got)
	}
	if fw.readBacks != 0 {
		t.Fatalf("ReadBack called %d times", fw.readBacks)
	}
}

func TestRecoverAtStartupEvidence(t *testing.T) {
	crashed := tunnel.RecoveryReport{Tunnels: []string{"home-vpn"}, DNSRestored: []string{"home-vpn"}}
	cleaned := crashed
	cleaned.FirewallCleaned = true
	cases := []struct {
		name    string
		journal bool
		fwOK    bool
		report  tunnel.RecoveryReport
		notice  bool
		flushed bool
	}{
		{name: "firewall journal, cleanup ok", journal: true, fwOK: true, notice: true, flushed: true},
		{name: "firewall journal, cleanup failed", journal: true},
		{name: "tunnel journal, cleanup ok", report: cleaned, notice: true, flushed: true},
		{name: "tunnel journal, firewall recovery ok", fwOK: true, report: crashed, notice: true, flushed: true},
		{name: "tunnel journal, cleanup failed", report: crashed, notice: true},
	}
	for _, c := range cases {
		fw := &startupFW{journal: c.journal, recovered: c.fwOK}
		got := recoverAtStartup(fw, func() tunnel.RecoveryReport { return c.report })
		if (got != nil) != c.notice {
			t.Errorf("%s: recovery = %+v", c.name, got)
			continue
		}
		if got != nil && (got.FirewallFlushed != c.flushed || !slices.Equal(got.TunnelsRecovered, c.report.Tunnels)) {
			t.Errorf("%s: recovery = %+v, want flushed=%v", c.name, got, c.flushed)
		}
		if fw.readBacks != 0 {
			t.Errorf("%s: ReadBack called %d times", c.name, fw.readBacks)
		}
	}
}

// The journal is read before tunnel recovery, whose cleanup removes it.
func TestRecoverAtStartupReadsJournalFirst(t *testing.T) {
	fw := &startupFW{journal: true}
	got := recoverAtStartup(fw, func() tunnel.RecoveryReport {
		fw.journal = false
		return tunnel.RecoveryReport{FirewallCleaned: true}
	})
	if got == nil || !got.FirewallFlushed {
		t.Fatalf("recovery = %+v", got)
	}
}
