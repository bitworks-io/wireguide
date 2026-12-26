//go:build !windows

package gui

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/korjwl1/wireguide/internal/elevate"
	"github.com/korjwl1/wireguide/internal/ipc"
)

type fakeHelper struct {
	addr     string
	shutdown atomic.Int32
	force    atomic.Int32
	ifIdle   atomic.Int32
}

// fakeHelperOpts shapes a fake helper; the zero value is a current, idle one.
type fakeHelperOpts struct {
	version        string // IPC version; "" is this build's
	wanted, active []string
	activeErr      error
	noIfIdle       bool // current version, but no ShutdownIfIdle handler
	// ifIdle answers Helper.ShutdownIfIdle; nil accepts.
	ifIdle func() (interface{}, error)
}

// startFakeHelper serves Ping/ActiveTunnels/Shutdown on a short socket path.
func startFakeHelper(t *testing.T, wanted, active []string) *fakeHelper {
	t.Helper()
	return startFakeHelperWith(t, fakeHelperOpts{wanted: wanted, active: active})
}

// startFakeHelperWith also serves ForceShutdown and, unless the version
// predates it, ShutdownIfIdle.
func startFakeHelperWith(t *testing.T, o fakeHelperOpts) *fakeHelper {
	t.Helper()
	if o.version == "" {
		o.version = ipc.ProtocolVersion
	}
	dir, err := os.MkdirTemp("/tmp", "wg-repair-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	f := &fakeHelper{addr: filepath.Join(dir, "s.sock")}
	l, err := ipc.Listen(f.addr, -1, "")
	if err != nil {
		t.Fatal(err)
	}
	server := ipc.NewServer(l)
	server.Handle(ipc.MethodPing, func(json.RawMessage) (interface{}, error) {
		return ipc.PingResponse{Version: o.version, PID: 0, WantedTunnels: o.wanted}, nil
	})
	server.Handle(ipc.MethodActiveTunnels, func(json.RawMessage) (interface{}, error) {
		return ipc.ActiveTunnelsResponse{Names: o.active}, o.activeErr
	})
	server.Handle(ipc.MethodShutdown, func(json.RawMessage) (interface{}, error) {
		f.shutdown.Add(1)
		return ipc.Empty{}, nil
	})
	server.Handle(ipc.MethodForceShutdown, func(json.RawMessage) (interface{}, error) {
		f.force.Add(1)
		return ipc.Empty{}, nil
	})
	if !o.noIfIdle && ipc.MinorOf(o.version) >= shutdownIfIdleMinor {
		server.Handle(ipc.MethodShutdownIfIdle, func(json.RawMessage) (interface{}, error) {
			f.ifIdle.Add(1)
			if o.ifIdle != nil {
				return o.ifIdle()
			}
			return ipc.ShutdownIfIdleResponse{}, nil
		})
	}
	go server.Serve()
	t.Cleanup(server.Shutdown)
	return f
}

func holderFor(t *testing.T, addr string) *ipc.ClientHolder {
	t.Helper()
	c, err := ipc.NewClient(addr)
	if err != nil {
		t.Fatal(err)
	}
	h := ipc.NewClientHolder(c)
	t.Cleanup(h.Close)
	return h
}

func TestRepairRefusedWhileTunnelsInUse(t *testing.T) {
	cases := map[string]struct{ wanted, active []string }{
		"wanted or pending restore": {wanted: []string{"home-vpn"}},
		"connected":                 {active: []string{"office-vpn"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := startFakeHelper(t, c.wanted, c.active)
			var spawned atomic.Int32
			spawn := func(context.Context, elevate.Args) error { spawned.Add(1); return nil }
			err := repairHelperWith(context.Background(), holderFor(t, f.addr), nil,
				elevate.Args{SocketPath: f.addr, ForceReinstall: true}, spawn)
			if !errors.Is(err, ErrHelperRepairBusy) {
				t.Fatalf("err = %v, want ErrHelperRepairBusy", err)
			}
			if spawned.Load() != 0 || f.shutdown.Load() != 0 {
				t.Fatalf("refused repair still acted: spawned=%d shutdown=%d", spawned.Load(), f.shutdown.Load())
			}
			if helperRepairing.Load() {
				t.Fatal("helperRepairing left set after a refusal")
			}
		})
	}
}

// With nothing in use, an answering helper is shut down gracefully and the
// reinstall path (ForceReinstall) is taken; with no helper at all it still
// proceeds, which is the case repair exists for.
func TestRepairProceedsWhenIdleOrUnreachable(t *testing.T) {
	f := startFakeHelper(t, nil, nil)
	var gotForce atomic.Bool
	spawn := func(_ context.Context, a elevate.Args) error {
		gotForce.Store(a.ForceReinstall)
		return errors.New("stop here")
	}
	err := repairHelperWith(context.Background(), holderFor(t, f.addr), nil,
		elevate.Args{SocketPath: f.addr, ForceReinstall: true}, spawn)
	if err == nil || errors.Is(err, ErrHelperRepairBusy) {
		t.Fatalf("err = %v, want the spawn failure", err)
	}
	if f.ifIdle.Load() != 1 || f.shutdown.Load() != 0 || !gotForce.Load() {
		t.Fatalf("ifIdle=%d shutdown=%d forceReinstall=%v", f.ifIdle.Load(), f.shutdown.Load(), gotForce.Load())
	}

	var spawned atomic.Int32
	spawn = func(context.Context, elevate.Args) error { spawned.Add(1); return errors.New("stop here") }
	dir, _ := os.MkdirTemp("/tmp", "wg-repair-")
	defer os.RemoveAll(dir)
	_ = repairHelperWith(context.Background(), &ipc.ClientHolder{}, nil,
		elevate.Args{SocketPath: filepath.Join(dir, "none.sock")}, spawn)
	if spawned.Load() != 1 {
		t.Fatalf("spawn calls = %d, want 1 for an unreachable helper", spawned.Load())
	}
}

// runRepair repairs against f and reports the error and the spawn count.
func runRepair(t *testing.T, f *fakeHelper) (*ipc.ClientHolder, int, error) {
	t.Helper()
	spawned := 0
	spawn := func(context.Context, elevate.Args) error { spawned++; return errors.New("stop here") }
	holder := holderFor(t, f.addr)
	err := repairHelperWith(context.Background(), holder, nil,
		elevate.Args{SocketPath: f.addr, ForceReinstall: true}, spawn)
	return holder, spawned, err
}

// Every refusal leaves the helper running, asks for no password and keeps the
// app's own connection open.
func TestRepairRefusesWithoutEscalating(t *testing.T) {
	cases := map[string]struct {
		opts   fakeHelperOpts
		want   error
		ifIdle int32
	}{
		"tunnel query fails": {
			opts: fakeHelperOpts{activeErr: errors.New("boom")},
			want: ErrHelperRepairUnchecked,
		},
		"tunnel query fails with a wanted tunnel": {
			opts: fakeHelperOpts{wanted: []string{"home-vpn"}, activeErr: errors.New("boom")},
			want: ErrHelperRepairUnchecked,
		},
		"tunnel query fails on an older helper": {
			opts: fakeHelperOpts{version: "1.16", activeErr: errors.New("boom")},
			want: ErrHelperRepairUnchecked,
		},
		"connect came up after the check": {
			opts: fakeHelperOpts{ifIdle: func() (interface{}, error) {
				return ipc.ShutdownIfIdleResponse{Refused: true, Tunnels: []string{"office-vpn"}}, nil
			}},
			want:   ErrHelperRepairBusy,
			ifIdle: 1,
		},
		"idle shutdown errors": {
			opts:   fakeHelperOpts{ifIdle: func() (interface{}, error) { return nil, errors.New("boom") }},
			want:   ErrHelperRepairUnchecked,
			ifIdle: 1,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := startFakeHelperWith(t, c.opts)
			holder, spawned, err := runRepair(t, f)
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if spawned != 0 || f.shutdown.Load() != 0 || f.force.Load() != 0 || f.ifIdle.Load() != c.ifIdle {
				t.Fatalf("spawned=%d shutdown=%d force=%d ifIdle=%d", spawned, f.shutdown.Load(), f.force.Load(), f.ifIdle.Load())
			}
			if holder.Get().IsClosed() {
				t.Fatal("the app's connection was closed by a refusal")
			}
		})
	}
}

// An older helper has no ShutdownIfIdle and is stopped the previous way.
func TestRepairOlderHelperUsesShutdown(t *testing.T) {
	f := startFakeHelperWith(t, fakeHelperOpts{version: "1.16"})
	_, spawned, err := runRepair(t, f)
	if errors.Is(err, ErrHelperRepairBusy) || errors.Is(err, ErrHelperRepairUnchecked) {
		t.Fatalf("err = %v", err)
	}
	if spawned != 1 || f.shutdown.Load() != 1 || f.ifIdle.Load() != 0 {
		t.Fatalf("spawned=%d shutdown=%d ifIdle=%d", spawned, f.shutdown.Load(), f.ifIdle.Load())
	}
}

// Method-not-found is the one ShutdownIfIdle error that falls back to Shutdown.
func TestRepairMethodNotFoundFallsBack(t *testing.T) {
	f := startFakeHelperWith(t, fakeHelperOpts{noIfIdle: true})
	_, spawned, err := runRepair(t, f)
	if errors.Is(err, ErrHelperRepairBusy) || errors.Is(err, ErrHelperRepairUnchecked) {
		t.Fatalf("err = %v", err)
	}
	if spawned != 1 || f.shutdown.Load() != 1 || f.force.Load() != 0 {
		t.Fatalf("spawned=%d shutdown=%d force=%d", spawned, f.shutdown.Load(), f.force.Load())
	}
}

func TestRepairGuardAndRecovery(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	spawn := func(context.Context, elevate.Args) error {
		close(entered)
		<-release
		return errors.New("stop here")
	}
	dir, _ := os.MkdirTemp("/tmp", "wg-repair-")
	defer os.RemoveAll(dir)
	args := elevate.Args{SocketPath: filepath.Join(dir, "none.sock")}
	done := make(chan error, 1)
	go func() { done <- repairHelperWith(context.Background(), &ipc.ClientHolder{}, nil, args, spawn) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("repair never reached spawn")
	}
	if !helperRepairing.Load() {
		t.Fatal("helperRepairing not set during repair")
	}
	// A second repair is refused, and background recovery stays hands-off.
	if err := repairHelperWith(context.Background(), &ipc.ClientHolder{}, nil, args, spawn); err == nil {
		t.Fatal("concurrent repair was allowed")
	}
	orig := recoveryDial
	t.Cleanup(func() { recoveryDial = orig })
	recoveryDial = func(context.Context, string) (*ipc.Client, error) {
		t.Error("recoverHelper dialled during a repair")
		return nil, errors.New("must not dial")
	}
	if recoverHelper(&ipc.ClientHolder{}, nil, "", make(chan struct{})) {
		t.Fatal("recoverHelper succeeded during a repair")
	}
	close(release)
	<-done
	if helperRepairing.Load() {
		t.Fatal("helperRepairing left set after repair")
	}
}
