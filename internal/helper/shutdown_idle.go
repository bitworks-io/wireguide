package helper

import (
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/korjwl1/wireguide/internal/ipc"
)

// errShuttingDown is what a connect gets once Helper.ShutdownIfIdle accepted.
var errShuttingDown = errors.New("the helper is shutting down; try again")

var (
	// shutdownIfIdleWait bounds the wait for connectMu. Package vars for
	// tests, like beginShutdown.
	shutdownIfIdleWait = 2 * time.Second
	// beginShutdown takes the same path as Helper.Shutdown.
	beginShutdown = func(h *Helper) { _, _ = h.handleShutdown(nil) }
)

// handleShutdownIfIdle implements Helper.ShutdownIfIdle: shut down only if no
// tunnel is connected, wanted or pending restore, deciding under connectMu so
// no connect can slip in between the check and the shutdown. A lock that stays
// held means a tunnel operation is running, which counts as busy.
func (h *Helper) handleShutdownIfIdle(_ json.RawMessage) (interface{}, error) {
	deadline := time.Now().Add(shutdownIfIdleWait)
	for !h.connectMu.TryLock() {
		if time.Now().After(deadline) {
			slog.Info("shutdown if idle: refused, a tunnel operation is running")
			return ipc.ShutdownIfIdleResponse{Refused: true}, nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	// A restore still in progress owns tunnels resetTunnels does not list yet.
	h.registerPendingRestore()
	if tunnels := h.resetTunnels(); len(tunnels) > 0 {
		h.connectMu.Unlock()
		slog.Info("shutdown if idle: refused, tunnels in use", "tunnels", tunnels)
		return ipc.ShutdownIfIdleResponse{Refused: true, Tunnels: tunnels}, nil
	}
	h.shuttingDown = true
	h.connectMu.Unlock()
	beginShutdown(h)
	return ipc.ShutdownIfIdleResponse{}, nil
}
