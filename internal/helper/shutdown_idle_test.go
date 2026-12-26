package helper

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/korjwl1/wireguide/internal/domain"
	"github.com/korjwl1/wireguide/internal/ipc"
	"github.com/korjwl1/wireguide/internal/reconnect"
)

// newIdleHelper is a test helper whose shutdown is only counted.
func newIdleHelper(t *testing.T, names ...string) (*Helper, *resetStubs, *int) {
	t.Helper()
	h, _, st := newResetHelper(t, names...)
	shutdowns := new(int)
	prevBegin, prevWait := beginShutdown, shutdownIfIdleWait
	t.Cleanup(func() { beginShutdown, shutdownIfIdleWait = prevBegin, prevWait })
	beginShutdown = func(*Helper) { *shutdowns++ }
	shutdownIfIdleWait = 100 * time.Millisecond
	return h, st, shutdowns
}

func shutdownIfIdle(t *testing.T, h *Helper) ipc.ShutdownIfIdleResponse {
	t.Helper()
	out, err := h.handleShutdownIfIdle(nil)
	if err != nil {
		t.Fatal(err)
	}
	return out.(ipc.ShutdownIfIdleResponse)
}

func TestShutdownIfIdleRefusesTunnelsInUse(t *testing.T) {
	cases := map[string]func(*Helper, *resetStubs){
		"connected": func(_ *Helper, st *resetStubs) { st.live = []string{"home-vpn"} },
		"wanted":    func(h *Helper, _ *resetStubs) { h.activeCfgs["home-vpn"] = &domain.WireGuardConfig{Name: "home-vpn"} },
		"pending":   func(h *Helper, _ *resetStubs) { h.pendingDesired = map[string]struct{}{"home-vpn": {}} },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			h, st, shutdowns := newIdleHelper(t, "home-vpn")
			setup(h, st)
			resp := shutdownIfIdle(t, h)
			if !resp.Refused || !slices.Equal(resp.Tunnels, []string{"home-vpn"}) {
				t.Fatalf("resp = %+v", resp)
			}
			if *shutdowns != 0 || h.shuttingDown {
				t.Fatalf("refusal still acted: shutdowns=%d flag=%v", *shutdowns, h.shuttingDown)
			}
			if !h.connectMu.TryLock() {
				t.Fatal("connectMu left held")
			}
			h.connectMu.Unlock()
		})
	}
}

func TestShutdownIfIdleRefusesWhileConnectHoldsLock(t *testing.T) {
	h, _, shutdowns := newIdleHelper(t)
	h.connectMu.Lock()
	defer h.connectMu.Unlock()
	start := time.Now()
	if resp := shutdownIfIdle(t, h); !resp.Refused {
		t.Fatalf("resp = %+v", resp)
	}
	if *shutdowns != 0 || h.shuttingDown {
		t.Fatal("acted without the lock")
	}
	if waited := time.Since(start); waited < shutdownIfIdleWait {
		t.Fatalf("gave up after %v", waited)
	}
}

// Once accepted, no path brings a tunnel up.
func TestShutdownIfIdleThenEveryConnectRefused(t *testing.T) {
	h, _, shutdowns := newIdleHelper(t, "home-vpn")
	if resp := shutdownIfIdle(t, h); resp.Refused {
		t.Fatalf("idle helper refused: %+v", resp)
	}
	if *shutdowns != 1 || !h.shuttingDown {
		t.Fatalf("shutdowns=%d flag=%v", *shutdowns, h.shuttingDown)
	}
	cfg, err := h.userTunnelStore.Load("home-vpn")
	if err != nil {
		t.Fatal(err)
	}
	// User connect.
	raw, _ := json.Marshal(ipc.ConnectRequest{Config: cfg})
	if _, err := h.handleConnect(raw); !errors.Is(err, errShuttingDown) {
		t.Errorf("handleConnect = %v", err)
	}
	// Automation, restore, pending retry and reconnect under the kill switch
	// all go through these.
	h.connectMu.Lock()
	for name, err := range map[string]error{
		"owner":             h.doConnectWithOwnerHeld(cfg, nil),
		"held":              h.doConnectHeld(cfg),
		"restore":           restoreConnect(h, cfg),
		"under kill switch": connectUnderKillSwitch(h, cfg),
	} {
		if !errors.Is(err, errShuttingDown) {
			t.Errorf("%s = %v", name, err)
		}
	}
	h.connectMu.Unlock()

	// The reconnect retry's bare manager connect, by name and reconnect-all.
	prev := reconnectConnect
	t.Cleanup(func() { reconnectConnect = prev })
	reconnectConnect = func(*Helper, context.Context, *domain.WireGuardConfig) error {
		t.Error("reconnect connected after shutdown was accepted")
		return nil
	}
	h.activeCfgs["home-vpn"] = cfg
	if err := h.reconnectFn(context.Background(), "home-vpn"); !errors.Is(err, reconnect.ErrNothingToReconnect) {
		t.Errorf("reconnect by name = %v", err)
	}
	_ = h.reconnectFn(context.Background(), "")
}
