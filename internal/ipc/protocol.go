// Package ipc provides JSON-RPC 2.0 IPC between GUI and helper processes.
package ipc

import (
	"encoding/json"
	"fmt"
)

// Protocol version uses simple major.minor semver:
//   - MAJOR bumps when fields are RENAMED or REMOVED, or a method's
//     semantics change incompatibly. Helper and GUI with different
//     MAJOR versions refuse to talk.
//   - MINOR bumps when fields are ADDED to existing requests/responses
//     or NEW methods are introduced. Older clients ignore the extra
//     fields; newer clients tolerate older servers via optional
//     handling.
//
// The on-the-wire format is "major.minor" so this stays trivial to
// compare in protocol_test.go.
// Minor 1 added Request.Transient and Helper.RequestQuit / event.quit.
// All three are additive: an older helper ignores the Transient field
// (treating a CLI client as a control connection, i.e. the pre-1.1
// behaviour) and answers RequestQuit with method-not-found, which the
// CLI reports as "this helper is too old to stop from the CLI".
// Minor 2 added PingResponse.GUIAttached. With launchd socket activation a
// successful dial no longer proves the app is running (the dial itself starts
// the helper), so the CLI needs the helper to say whether a GUI is attached.
// Minor 3 adds wanted_tunnels so pending restore/backoff remains visible to
// CLI status/disconnect/stop even when no GUI or transport is currently up.
// Minor 4 adds serialized profile deletion in the helper.
// Minor 5 adds WireGuard backend selection and its settings-change event field.
// Minor 6 adds AutomationTunnelDecision.Blocked (loop-watchdog block) to Automation.Preview.
// Minor 7 adds ConnectionStatus.CounterEpoch, a per-engine identity that keeps
// RX/TX totals apart across reconnects.
// Minor 8 adds ErrCodeNotConnected for a disconnect of a tunnel that is not
// connected; clients still accept the older helpers' generic error.
// Minor 9 adds the read-only Diag.Snapshot (WireGuide pf anchors / nft tables
// for the diagnostics bundle); an older helper answers method-not-found and
// the bundle records the section as unavailable.
// Minor 10 adds the read-only Firewall.Status method, the per-tunnel
// dns_mode / dns_servers / dns_protected status fields and
// CriticalErrorPayload.Code. An older helper answers Firewall.Status with
// method-not-found and omits the fields, which the GUI reports as unknown.
// Minor 11 adds the read-only Helper.Info method and the optional action
// field on event.critical_error, so the GUI can offer a user-initiated
// "Repair helper" instead of telling the user to quit and reopen.
// Minor 12 adds event.automation (per-tunnel Automation decisions). The older
// event.automation_skipped is still sent alongside it.
// Minor 13 adds AutomationPreviewResponse.Medium (connection type of the primary
// interface) for connection-type automation rules.
// Minor 14 adds Network.ResetDNS, the "Reset DNS & firewall" escape hatch; an
// older helper answers method-not-found and clients say it must be updated.
// Minor 15 adds the status fields last_change_reason / last_change_at (why a
// tunnel came up) and the top-level recent_disconnects map (why a tunnel
// recently went down), used for change reasons in the connection history.
// Minor 16 adds Helper.Info's optional recovery object (what startup crash
// recovery cleaned up: tunnels, DNS, firewall rules); an older helper omits
// it.
// Minor 17 adds the read-only Diag.HelperLog (the helper's own log files,
// which are root-only, for the diagnostics bundle). An older helper answers
// method-not-found and the bundle reads the file directly if it can. It also
// adds Helper.ShutdownIfIdle, which Repair uses so it cannot drop a tunnel
// that came up after its check.
const (
	ProtocolMajor = 1
	ProtocolMinor = 17
)

// ProtocolVersion is the canonical "major.minor" string used in
// PingResponse.Version. Mismatched majors abort the handshake.
// Derived from the constants above so bumping them cannot silently
// leave the wire string behind.
var ProtocolVersion = fmt.Sprintf("%d.%d", ProtocolMajor, ProtocolMinor)

// MajorVersionMatches reports whether two "major.minor" version strings
// share the same MAJOR. A missing dot is treated as MAJOR-only
// (backward-compatible with the legacy "1" wire format from old helpers).
func MajorVersionMatches(a, b string) bool {
	return majorOf(a) == majorOf(b)
}

// MinorOf returns the numeric minor of a "major.minor" version string, or 0
// when there is none (legacy "1" wire format) or it is not a number.
func MinorOf(v string) int {
	for i := 0; i < len(v); i++ {
		if v[i] == '.' {
			n := 0
			for _, c := range v[i+1:] {
				if c < '0' || c > '9' {
					break
				}
				n = n*10 + int(c-'0')
			}
			return n
		}
	}
	return 0
}

func majorOf(v string) string {
	for i := 0; i < len(v); i++ {
		if v[i] == '.' {
			return v[:i]
		}
	}
	return v
}

// Request is a JSON-RPC 2.0 request.
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      uint64          `json:"id,omitempty"` // 0 for notifications
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`

	// Transient marks a short-lived client (the `wireguide ctl` CLI) that
	// must NOT be counted as a control connection. Control connections
	// drive the helper's shutdown grace window: attaching cancels it and
	// detaching re-arms it. A CLI command connects and exits within
	// milliseconds, so without this flag every `ctl` invocation would
	// re-arm the 10s "GUI disconnected" window and cut a GUI-less
	// helper's remaining life down to 10 seconds — the CLI would be
	// killing the very helper it just talked to.
	//
	// The GUI leaves this false: it is the connection whose presence
	// legitimately means "the user wants WireGuide running".
	Transient bool `json:"transient,omitempty"`
}

// Response is a JSON-RPC 2.0 response.
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      uint64          `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

// Error is a JSON-RPC 2.0 error.
type Error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Message }

// Error codes
const (
	ErrCodeParseError     = -32700
	ErrCodeInvalidRequest = -32600
	ErrCodeMethodNotFound = -32601
	ErrCodeInvalidParams  = -32602
	ErrCodeInternalError  = -32603
	ErrCodeAppError       = -32000
	ErrCodeNotConnected   = -32001
)

// RPC method names
const (
	MethodPing     = "Helper.Ping"
	MethodShutdown = "Helper.Shutdown"
	// MethodShutdownIfIdle shuts the helper down only when no tunnel is
	// connected, wanted or pending restore, and afterwards refuses to bring
	// one up. It is a separate method, not a parameter of Helper.Shutdown,
	// because an older helper would ignore the parameter and shut down.
	MethodShutdownIfIdle = "Helper.ShutdownIfIdle"
	// MethodForceShutdown is the escalation when MethodShutdown is ignored
	// or replied to with an error. The helper handler immediately
	// terminates the process (os.Exit) without running the graceful
	// teardown — used by the GUI's upgrade path when a wedged helper
	// must be cleared. The GUI cannot kill the helper from outside
	// because the helper runs as root/SYSTEM and the GUI is a normal
	// user, so cross-privilege kill is the helper's job.
	MethodForceShutdown = "Helper.ForceShutdown"
	MethodSubscribe     = "Helper.Subscribe"
	MethodSetLogLevel   = "Helper.SetLogLevel"
	MethodConnect       = "Tunnel.Connect"
	MethodDisconnect    = "Tunnel.Disconnect"
	MethodStatus        = "Tunnel.Status"
	MethodIsConnected   = "Tunnel.IsConnected"
	MethodActiveName    = "Tunnel.ActiveName"
	MethodActiveTunnels = "Tunnel.ActiveTunnels"
	// Profile mutations that inspect live state run under helper connectMu.
	MethodRename           = "Tunnel.Rename"
	MethodDelete           = "Tunnel.Delete"
	MethodSetKillSwitch    = "Firewall.SetKillSwitch"
	MethodSetDNSProtection = "Firewall.SetDNSProtection"
	// MethodFirewallStatus is read-only: the wanted vs actually loaded DNS
	// protection and kill-switch state (read back from pf on macOS).
	MethodFirewallStatus   = "Firewall.Status"
	MethodSetHealthCheck   = "Monitor.SetHealthCheck"
	MethodSetPinInterface  = "Network.SetPinInterface"
	MethodSetTunnelBackend = "Network.SetTunnelBackend"
	MethodReportSSID       = "Wifi.ReportSSID"
	// MethodAutomationPreview is a read-only dry-run: it evaluates the
	// current Automation rules against the current network context and
	// returns each tunnel's decision WITHOUT connecting/disconnecting.
	MethodAutomationPreview = "Automation.Preview"
	// MethodDiagSnapshot is a read-only dump of root-only firewall state
	// (the WireGuide pf anchors / nft tables) for the diagnostics bundle. It
	// takes no parameters, so no client input reaches an exec.
	MethodDiagSnapshot = "Diag.Snapshot"
	// MethodDiagHelperLog returns a chunk of one of the helper's own log
	// files, selected by name (never by path), for the diagnostics bundle.
	MethodDiagHelperLog = "Diag.HelperLog"
	// MethodRequestQuit asks the helper to bring the WHOLE app down —
	// this is `wireguide ctl stop`. It is deliberately NOT the same as
	// MethodShutdown: shutting the helper down while the GUI is still
	// running just makes the GUI's health monitor bring it back (on macOS
	// the reconnect itself re-activates it via launchd). Instead the helper broadcasts
	// EventQuit so a connected GUI terminates itself, and the GUI's own
	// shutdown path then stops the helper. With no GUI attached the
	// helper simply shuts itself down.
	MethodRequestQuit = "Helper.RequestQuit"
	// MethodHelperInfo is a read-only description of the running helper
	// (version, how it was started, socket, pid) for the Settings status
	// card. Minor 6; an older helper answers method-not-found.
	MethodHelperInfo = "Helper.Info"
	// MethodResetDNS flushes WireGuide's firewall rules and split-DNS keys,
	// retries any retained DNS recovery journal now and flushes the DNS
	// cache. Refused while a tunnel is connected, wanted or pending restore
	// (unless forced) or while the kill switch is wanted. Minor 7.
	MethodResetDNS = "Network.ResetDNS"
)

// Event names (server → client notifications)
const (
	EventStatus            = "event.status"
	EventReconnect         = "event.reconnect"
	EventLog               = "event.log"
	EventWifiSSID          = "event.wifi_ssid"
	EventAutomationChanged = "event.automation_changed"
	EventAutoConnect       = "event.auto_connect"
	EventAutomationSkipped = "event.automation_skipped"
	// EventAutomation reports an Automation decision: every executed
	// rule-driven connect/disconnect (success or failure), and a
	// held/latched/skipped_overlap decision when it changes for a tunnel.
	// Protocol minor >= 12.
	EventAutomation = "event.automation"
	// EventForcedDisconnect tells the GUI the helper tore a tunnel down on
	// its own — the endpoint-route watchdog found a routing loop (#49) —
	// so the user learns why it went down and that it won't come back by
	// itself.
	EventForcedDisconnect = "event.forced_disconnect"
	// EventQuit tells a connected GUI to terminate — the cross-platform
	// half of `wireguide ctl stop`. The GUI runs its normal quit path
	// (which disconnects tunnels and stops the helper), so no per-OS
	// "quit that application" mechanism is needed.
	EventQuit = "event.quit"
	// EventCriticalError signals that a background goroutine inside the
	// helper has died permanently (e.g. exceeded goSafe restart budget).
	// The GUI is expected to surface this via a banner/toast so the user
	// knows tunnels may no longer reflect real state.
	EventCriticalError   = "event.critical_error"
	EventRecoveryWarning = "event.recovery_warning"
	// EventSettingsChanged is broadcast when a firewall/monitor setting is
	// applied via IPC (kill switch, DNS protection, health check, pin
	// interface, log level) — usually from the CLI. It carries the changed
	// value so a running GUI can update its toggle without racing a
	// re-read of config.json.
	EventSettingsChanged = "event.settings_changed"
)

// CodedError is an error that carries a specific JSON-RPC error code.
// Handlers can return this to override the default ErrCodeAppError.
type CodedError struct {
	Code    int
	Message string
}

func (e *CodedError) Error() string { return e.Message }

// NewRequest creates a request with auto-serialized params.
func NewRequest(id uint64, method string, params interface{}) (*Request, error) {
	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	return &Request{JSONRPC: "2.0", ID: id, Method: method, Params: raw}, nil
}

// NewNotification creates a notification (no ID, no response expected).
func NewNotification(method string, params interface{}) (*Request, error) {
	req, err := NewRequest(0, method, params)
	if err != nil {
		return nil, err
	}
	return req, nil
}

// NewResponse creates a successful response.
func NewResponse(id uint64, result interface{}) (*Response, error) {
	var raw json.RawMessage
	if result != nil {
		b, err := json.Marshal(result)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	return &Response{JSONRPC: "2.0", ID: id, Result: raw}, nil
}

// NewErrorResponse creates an error response.
func NewErrorResponse(id uint64, code int, message string) *Response {
	return &Response{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &Error{Code: code, Message: message},
	}
}

// IsNotification returns true if this is a notification (no ID).
func (r *Request) IsNotification() bool {
	return r.ID == 0
}
