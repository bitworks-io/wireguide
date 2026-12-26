package helper

import (
	"log/slog"

	"github.com/korjwl1/wireguide/internal/firewall"
	"github.com/korjwl1/wireguide/internal/ipc"
	"github.com/korjwl1/wireguide/internal/tunnel"
)

// recoveryJournal is implemented by a firewall backend that keeps a journal of
// what it changed (macOS pf lease). The journal is removed when the change is
// released, so finding one at startup means it never was.
type recoveryJournal interface {
	HasRecoveryJournal() bool
}

// recoverAtStartup runs tunnel crash recovery and then firewall crash
// recovery, and returns the Helper.Info report (nil when nothing was cleaned
// up). It must run before any tunnel brings rules up.
func recoverAtStartup(fw firewall.FirewallManager, recoverTunnels func() tunnel.RecoveryReport) *ipc.HelperRecovery {
	// Read first: recovery removes the journal.
	journal := false
	if j, ok := fw.(recoveryJournal); ok {
		journal = j.HasRecoveryJournal()
	}
	report := recoverTunnels()
	// Restores OS-level firewall state the previous helper left behind.
	fwRecovered := fw.RecoverFromCrash()
	if fwRecovered {
		slog.Warn("recovered firewall state from previous crash")
	}
	r := startupRecovery(report, journal, fwRecovered)
	if r != nil {
		slog.Info("startup recovery cleaned up after the previous helper",
			"tunnels", r.TunnelsRecovered, "dns_restored", r.DNSRestored,
			"firewall_flushed", r.FirewallFlushed)
	}
	return r
}

// startupRecovery turns the crash-recovery results into the report. The
// cleanup functions also succeed when there was nothing to clean, so firewall
// rules count as flushed only with evidence that something was left behind (a
// firewall journal or a tunnel journal) and a cleanup that succeeded.
func startupRecovery(report tunnel.RecoveryReport, journal, fwRecovered bool) *ipc.HelperRecovery {
	evidence := journal || len(report.Tunnels) > 0
	flushed := evidence && (report.FirewallCleaned || fwRecovered)
	if len(report.Tunnels) == 0 && len(report.DNSRestored) == 0 && !flushed {
		return nil
	}
	return &ipc.HelperRecovery{
		TunnelsRecovered: report.Tunnels,
		DNSRestored:      report.DNSRestored,
		FirewallFlushed:  flushed,
	}
}
