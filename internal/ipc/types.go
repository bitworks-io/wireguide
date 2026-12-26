package ipc

import (
	"time"

	"github.com/korjwl1/wireguide/internal/automation"
	"github.com/korjwl1/wireguide/internal/domain"
)

// Empty is used for requests/responses with no payload.
type Empty struct{}

// PingResponse is returned from Helper.Ping.
type PingResponse struct {
	Version       string   `json:"version"`     // IPC protocol version
	AppVersion    string   `json:"app_version"` // Application version (e.g. "0.1.5")
	PID           int      `json:"pid"`
	GUIAttached   bool     `json:"gui_attached"`
	WantedTunnels []string `json:"wanted_tunnels,omitempty"`
}

// GUIKnown distinguishes absent metadata in older helpers.
func (p PingResponse) GUIKnown() bool { return MinorOf(p.Version) >= 2 }

// HelperInfoResponse is the read-only result of Helper.Info (protocol minor
// >= 11).
type HelperInfoResponse struct {
	AppVersion      string `json:"app_version"`
	ProtocolVersion string `json:"protocol_version"`
	PID             int    `json:"pid"`
	StartedAt       string `json:"started_at"` // RFC3339
	// StartMode is "launchd-socket" (launchd started the helper through its
	// socket), "legacy" (the helper listens on its own socket) or "direct".
	StartMode  string `json:"start_mode"`
	SocketPath string `json:"socket_path"`
	// ActivationReason says how the helper came to run in that mode. It
	// describes the helper's side only; it does not claim which client
	// connection caused a launchd start.
	ActivationReason string `json:"activation_reason,omitempty"`
	GUIAttached      bool   `json:"gui_attached"`
	// Recovery is what this helper's startup crash recovery cleaned up after
	// the previous helper process; nil when it found nothing to clean.
	// Protocol minor >= 16.
	Recovery *HelperRecovery `json:"recovery,omitempty"`
}

// HelperRecovery reports startup crash recovery (HelperInfoResponse.Recovery).
type HelperRecovery struct {
	// TunnelsRecovered are tunnels whose leftover routes/DNS/interface state
	// from a previous helper were cleaned up.
	TunnelsRecovered []string `json:"tunnels_recovered,omitempty"`
	// DNSRestored are the tunnels whose DNS changes were undone.
	DNSRestored []string `json:"dns_restored,omitempty"`
	// FirewallFlushed is true when recovery found a journal of a previous
	// helper's changes (a tunnel journal, or the macOS pf lease journal) and
	// the firewall cleanup succeeded.
	FirewallFlushed bool `json:"firewall_flushed,omitempty"`
}

// ResetDNSRequest is the parameter for Network.ResetDNS (protocol minor >= 14).
type ResetDNSRequest struct {
	// Force disconnects every connected, wanted or pending-restore tunnel
	// first, as an explicit user Off.
	Force bool `json:"force,omitempty"`
	// KillSwitchOff turns the kill switch setting off first. Without it a
	// wanted kill switch refuses the reset: its blockade would come back on
	// the next reconcile tick.
	KillSwitchOff bool `json:"kill_switch_off,omitempty"`
}

// Reasons a Network.ResetDNS request was refused (ResetDNSResponse.Reason).
const (
	ResetRefusedTunnels    = "tunnels_active"
	ResetRefusedKillSwitch = "kill_switch_on"
)

// ResetDNSResponse reports a Network.ResetDNS run. A refused request changed
// nothing. Steps run in order; a failed step does not hide the others.
type ResetDNSResponse struct {
	Refused bool   `json:"refused"`
	Reason  string `json:"reason,omitempty"`
	// ConnectedTunnels lists the tunnels that caused a refusal, or that were
	// still up after a forced disconnect.
	ConnectedTunnels []string       `json:"connected_tunnels,omitempty"`
	Steps            []ResetDNSStep `json:"steps"`
}

// ResetDNSStep is one step of a reset. DetailKey/DetailParams let the GUI
// localize the detail; Detail is the English text (CLI, and the fallback).
type ResetDNSStep struct {
	Name         string            `json:"name"`
	OK           bool              `json:"ok"`
	DetailKey    string            `json:"detail_key,omitempty"`
	DetailParams map[string]string `json:"detail_params,omitempty"`
	Detail       string            `json:"detail"`
}

// ConnectRequest is the parameter for Tunnel.Connect.
type ConnectRequest struct {
	Config *domain.WireGuardConfig `json:"config"`
}

// ConnectionStatus is the wire representation of the tunnel connection state.
// It is a direct alias of the domain type — there used to be a separate
// `ConnectionStatusDTO` here that drifted from the tunnel package's Status
// struct and caused a `handshake_age` vs `last_handshake` field-name bug in
// the frontend. Unifying on the domain type prevents that class of bug.
type ConnectionStatus = domain.ConnectionStatus

// KillSwitchRequest is the parameter for Firewall.SetKillSwitch.
type KillSwitchRequest struct {
	Enabled bool `json:"enabled"`
}

// DNSProtectionRequest is the parameter for Firewall.SetDNSProtection.
type DNSProtectionRequest struct {
	Enabled bool `json:"enabled"`
	// DNSServers is ignored: the helper derives the servers from every
	// connected tunnel (issue #48). Kept so older clients still decode.
	DNSServers []string `json:"dns_servers,omitempty"`
}

// ReconnectStateDTO describes ongoing reconnection.
type ReconnectStateDTO struct {
	Reconnecting bool   `json:"reconnecting"`
	Attempt      int    `json:"attempt"`
	MaxAttempts  int    `json:"max_attempts"`
	NextRetry    string `json:"next_retry,omitempty"`
}

// LogEntry is a single structured log record forwarded from the helper
// to the GUI (and from the GUI to the frontend LogViewer). We keep it flat
// — no nested attrs — because the viewer just renders a one-line per entry.
type LogEntry struct {
	Time    string `json:"time"`    // RFC3339
	Level   string `json:"level"`   // "debug" | "info" | "warn" | "error"
	Source  string `json:"source"`  // "helper" | "gui"
	Message string `json:"message"` // human-readable text (already includes attrs)
}

// SetPinInterfaceRequest is the parameter for Network.SetPinInterface.
type SetPinInterfaceRequest struct {
	Enabled bool `json:"enabled"`
}

// SetTunnelBackendRequest is the parameter for Network.SetTunnelBackend.
type SetTunnelBackendRequest struct {
	Backend string `json:"backend"`
}

// SetHealthCheckRequest is the parameter for Monitor.SetHealthCheck.
type SetHealthCheckRequest struct {
	Enabled bool `json:"enabled"`
}

// SetLogLevelRequest is the parameter for Helper.SetLogLevel.
type SetLogLevelRequest struct {
	Level string `json:"level"` // "debug" | "info" | "warn" | "error"
}

// DisconnectRequest is the parameter for Tunnel.Disconnect.
// If TunnelName is empty, all tunnels are disconnected (backward compat).
type DisconnectRequest struct {
	TunnelName string `json:"tunnel_name,omitempty"`
}

// RenameRequest is the parameter for Tunnel.Rename. Helper-side rename
// closes the connect/disconnect serialization window so a Connect arriving
// between the GUI's "is it active?" check and the file rename can't leave
// the new name in activeCfgs while the file path moved underneath it.
type RenameRequest struct {
	OldName string `json:"old_name"`
	NewName string `json:"new_name"`
}

// DeleteRequest serializes profile removal with connection/recovery work.
// The GUI rejects active tunnels; the CLI may explicitly disconnect first.
type DeleteRequest struct {
	TunnelName string `json:"tunnel_name"`
	Disconnect bool   `json:"disconnect,omitempty"`
}

// ActiveTunnelsResponse lists all currently active tunnel names.
type ActiveTunnelsResponse struct {
	Names []string `json:"names"`
}

// BoolResponse wraps a single bool.
type BoolResponse struct {
	Value bool `json:"value"`
}

// StringResponse wraps a single string.
type StringResponse struct {
	Value string `json:"value"`
}

// RequestQuitResponse is returned from Helper.RequestQuit. NotifiedGUI
// distinguishes "the app is shutting down" from "there was no app, just a
// stray helper, and it's now stopping" so `ctl stop` can say which.
type RequestQuitResponse struct {
	NotifiedGUI bool `json:"notified_gui"`
}

// WifiSSIDPayload is broadcast by the helper whenever the system's
// active Wi-Fi SSID changes. The helper evaluates the automation rules
// itself; the GUI only displays the observed SSID and permission state.
type WifiSSIDPayload struct {
	OldSSID string `json:"old_ssid"`
	NewSSID string `json:"new_ssid"`
}

// ReportSSIDRequest is sent by the GUI to push the current SSID into the
// helper. On macOS 14+ the helper (a root LaunchDaemon) cannot read SSID
// via CoreWLAN because Location Services permission is tied to the GUI
// bundle. The GUI polls and forwards changes via this method.
type ReportSSIDRequest struct {
	SSID string `json:"ssid"`
}

// AutoConnectPayload is broadcast by the helper after a Wi-Fi rule auto-connects
// a tunnel. The GUI handles this by running the same post-connect refresh
// (refreshTunnels + refreshStatus) as after a manual connect click.
type AutoConnectPayload struct {
	TunnelName string `json:"tunnel_name"`
}

// AutomationSkippedPayload explains why a rule's connection was deferred.
type AutomationSkippedPayload struct {
	TunnelName string `json:"tunnel_name"`
	Reason     string `json:"reason"`
}

// Automation actions carried by AutomationEventPayload.Action.
const (
	AutomationActionConnect        = "connect"
	AutomationActionDisconnect     = "disconnect"
	AutomationActionHeld           = "held"
	AutomationActionLatched        = "latched"
	AutomationActionSkippedOverlap = "skipped_overlap"
)

// AutomationEventPayload is broadcast as EventAutomation (protocol minor
// >= 12). RuleIndex is the deciding rule's position in the tunnel's rule
// list, -1 when no single rule applies (a manual latch). RuleText is an
// English description of that rule ("SSID is not Home"); GUIs localise
// from the rule itself when they can. Error is set when an executed
// connect/disconnect failed. At is RFC3339 (UTC).
type AutomationEventPayload struct {
	Tunnel    string `json:"tunnel"`
	Action    string `json:"action"`
	RuleIndex int    `json:"rule_index"`
	RuleText  string `json:"rule_text"`
	SSID      string `json:"ssid"`
	Settled   bool   `json:"settled"`
	Error     string `json:"error,omitempty"`
	At        string `json:"at"`
}

// ForcedDisconnectPayload names a tunnel the helper tore down on its own
// and why (EventForcedDisconnect).
type ForcedDisconnectPayload struct {
	TunnelName string `json:"tunnel_name"`
	Reason     string `json:"reason"`
}

// CriticalErrorPayload describes a permanently-dead helper goroutine.
// Where is the goSafe name (e.g. "eventLoop", "latencyLoop"); Detail is a
// short human-readable summary of the last panic / restart-budget breach.
type CriticalErrorPayload struct {
	Where  string `json:"where"`
	Detail string `json:"detail"`
	// Code is an optional stable identifier ("helper_unavailable",
	// "dns_protection_failing") the GUI maps to a translated message; Detail
	// stays the English fallback. Action optionally names a remedy the GUI
	// can offer ("repair_helper"). Both are additive (Code since protocol
	// minor 10, Action since 11).
	Code   string `json:"code,omitempty"`
	Action string `json:"action,omitempty"`
}

// CriticalCodeDNSProtectionFailing: DNS protection is wanted but its rules
// keep failing to apply past the reconcile backoff.
const CriticalCodeDNSProtectionFailing = "dns_protection_failing"

// FirewallPermit is one resolver the DNS rules let through. Interface is ""
// for "any interface" (normal routing). Tunnel names the connected tunnel the
// resolver belongs to ("" when none matches).
type FirewallPermit struct {
	Interface string `json:"interface"`
	Server    string `json:"server"`
	Tunnel    string `json:"tunnel,omitempty"`
}

// FirewallStatusResponse is the read-only result of Firewall.Status.
type FirewallStatusResponse struct {
	// DNSProtectionWanted is the user's DNS protection setting.
	DNSProtectionWanted bool `json:"dns_protection_wanted"`
	// DNSProtectionActive is read back from pf on macOS (Source "pf"); on
	// other platforms, or when the read-back failed, it is the helper's view
	// of its last successful apply (Source "cached").
	DNSProtectionActive bool             `json:"dns_protection_active"`
	Source              string           `json:"source"`
	Permits             []FirewallPermit `json:"permits"`
	KillSwitchWanted    bool             `json:"kill_switch_wanted"`
	KillSwitchActive    bool             `json:"kill_switch_active"`
	// Suspended is true while a reconnect has the rules lifted on purpose;
	// the resume reapplies them.
	Suspended bool `json:"suspended"`
	// LastReconcileError is the most recent failed apply (DNS or kill
	// switch); DNSReconcileError only the DNS protection step's.
	LastReconcileError string `json:"last_reconcile_error,omitempty"`
	DNSReconcileError  string `json:"dns_reconcile_error,omitempty"`
	LastReconcileAt    string `json:"last_reconcile_at,omitempty"` // RFC3339
	// ReconcileFailures counts consecutive failed applies (DNS + kill switch).
	ReconcileFailures int    `json:"reconcile_failures,omitempty"`
	ReadBackError     string `json:"read_back_error,omitempty"`
}

// SettingsChangedPayload carries a single applied setting so a running
// GUI can reflect a change made through another client (the CLI). Only
// the field for the changed setting is non-nil.
type SettingsChangedPayload struct {
	KillSwitch    *bool   `json:"kill_switch,omitempty"`
	DNSProtection *bool   `json:"dns_protection,omitempty"`
	HealthCheck   *bool   `json:"health_check,omitempty"`
	PinInterface  *bool   `json:"pin_interface,omitempty"`
	LogLevel      *string `json:"log_level,omitempty"`
	TunnelBackend *string `json:"tunnel_backend,omitempty"`
}

// AutomationPreviewResponse is the read-only result of Automation.Preview:
// the network context the helper currently sees plus each rule-bearing
// tunnel's evaluated decision. No connect/disconnect is performed.
type AutomationPreviewResponse struct {
	SSID        string   `json:"ssid"`
	PhysicalIPs []string `json:"physical_ips"`
	GatewayMAC  string   `json:"gateway_mac"`
	// PrimaryIface is the default-route interface ("" when unknown).
	PrimaryIface  string `json:"primary_iface,omitempty"`
	PrimaryIsWiFi bool   `json:"primary_is_wifi,omitempty"`
	// Medium is the primary interface's connection type (wifi, wired,
	// tethered); "" when unknown (always on Windows).
	Medium string `json:"medium,omitempty"`
	Online bool   `json:"online"`
	// Settled is true once the network has been stable long enough for
	// negated rules to act; SettleRemainingSec counts down otherwise.
	Settled            bool                       `json:"settled"`
	SettleRemainingSec int                        `json:"settle_remaining_sec,omitempty"`
	Tunnels            []AutomationTunnelDecision `json:"tunnels"`
}

// AutomationTunnelDecision is one tunnel's evaluated desired state.
type AutomationTunnelDecision struct {
	Name      string `json:"name"`
	RuleCount int    `json:"rule_count"`
	// Decision is "connect" | "disconnect" | "unmanaged", or "held" (a
	// negated rule's input is unknown, so the tunnel is left alone) or
	// "latched" (a manual connect/disconnect overrides rules until the
	// network changes).
	Decision string `json:"decision"`
	Active   bool   `json:"active"`
	Held     bool   `json:"held,omitempty"`
	Latched  bool   `json:"latched,omitempty"`
	// Blocked is true when the loop watchdog has blocked this tunnel from
	// automatic (re)connects; a "connect" decision is then not acted on.
	Blocked    bool                      `json:"blocked,omitempty"`
	Evaluation *AutomationRuleEvaluation `json:"evaluation,omitempty"`
}

type AutomationRuleEvaluation struct {
	RuleIndex       int                   `json:"rule_index"`
	Condition       *automation.Condition `json:"condition,omitempty"`
	HasNegatedRules bool                  `json:"has_negated_rules"`
}

// RecoveryWarningPayload reports retained OS cleanup without disabling new connections.
type RecoveryWarningPayload struct {
	TunnelName string `json:"tunnel_name"`
	Detail     string `json:"detail"`
}

// DiagSnapshotResponse is the result of Diag.Snapshot: root-only state the
// GUI/CLI cannot read itself. Everything is the output of fixed read-only
// commands; no client-supplied input reaches an exec.
type DiagSnapshotResponse struct {
	// Platform is the helper's GOOS.
	Platform string `json:"platform,omitempty"`
	// Rulesets holds the WireGuide firewall objects the helper could list:
	// pf anchors on macOS, nft tables on Linux, none on Windows.
	Rulesets []DiagRuleset `json:"rulesets,omitempty"`
}

// ShutdownIfIdleResponse is the result of Helper.ShutdownIfIdle. Refused
// means nothing was done; Tunnels names what is in use, and is empty when the
// helper was too busy with a tunnel operation to check.
type ShutdownIfIdleResponse struct {
	Refused bool     `json:"refused,omitempty"`
	Tunnels []string `json:"tunnels,omitempty"`
}

// The file names HelperLogRequest accepts.
const (
	HelperLogFileLog    = "log"
	HelperLogFileStderr = "stderr"
)

// HelperLogChunkBytes is the most raw log bytes one Diag.HelperLog response
// carries. Base64 in JSON grows it by a third, which stays within the frame
// limit (maxFrameSize).
const HelperLogChunkBytes = 512 << 10

// HelperLogRequest asks for one of the helper's log files from Offset on.
type HelperLogRequest struct {
	File   string `json:"file"`
	Offset int64  `json:"offset"`
}

// HelperLogResponse is the result of Diag.HelperLog. Data is empty when
// Offset is at or past the end; Size and ModTime describe the file as it was
// for this call.
type HelperLogResponse struct {
	Data    []byte    `json:"data,omitempty"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
}

// DiagRuleset is one firewall object's loaded rules (or why it could not be read).
type DiagRuleset struct {
	// Kind is "pf-anchor" or "nft-table".
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	Rules string `json:"rules,omitempty"`
	Error string `json:"error,omitempty"`
}
