package gui

import "testing"

// The observed-SSID cache read by the history follows every record made
// through the shared report state, whichever reporter path made it.
func TestReportStateUpdatesObservedSSID(t *testing.T) {
	setCurrentSSID("")
	st := newSSIDReportState()

	st.report("HomeWiFi")
	if got := getCurrentSSID(); got != "HomeWiFi" {
		t.Fatalf("after report: observed SSID = %q, want HomeWiFi", got)
	}
	st.reportIfChanged("CafeWiFi")
	if got := getCurrentSSID(); got != "CafeWiFi" {
		t.Fatalf("after reportIfChanged: observed SSID = %q, want CafeWiFi", got)
	}
	if _, ok := st.reportRead(func() string { return "" }); !ok {
		t.Fatal("reportRead did not record")
	}
	if got := getCurrentSSID(); got != "" {
		t.Fatalf("after leaving Wi-Fi: observed SSID = %q, want empty", got)
	}
	st.forgetHelperName()
	st.reportIfChanged("HomeWiFi")
	if got := getCurrentSSID(); got != "HomeWiFi" {
		t.Fatalf("after helper restart: observed SSID = %q, want HomeWiFi", got)
	}
}
