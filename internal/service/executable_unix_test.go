//go:build linux || darwin

package service

import "testing"

func TestSystemdExecutable(t *testing.T) {
	const command = "ExecStart={ path=/opt/LAN Agent/agent ; argv[]=/opt/LAN Agent/agent --state /tmp/state ; ignore_errors=no ; pid=42 }\n"
	got, err := systemdExecutable(command)
	if err != nil || got != "/opt/LAN Agent/agent" {
		t.Fatalf("got %q, %v", got, err)
	}

	for _, invalid := range []string{"", "ExecStart=", "ExecStart={ path=/bin/agent }", command + command} {
		if got, err := systemdExecutable(invalid); err == nil {
			t.Errorf("accepted %q as %q", invalid, got)
		}
	}
}

func TestLaunchdExecutable(t *testing.T) {
	raw, err := plist(referenceLaunchdConfig())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := launchdExecutable([]byte(raw)); err != nil || got != DefaultInstallPath() {
		t.Fatalf("reference plist gave %q, %v", got, err)
	}

	const start = "<plist><dict><key>Label</key><string>" + Label + "</string>"
	const args = "<key>ProgramArguments</key><array><string>/bin/agent</string></array>"
	const end = "</dict></plist>"
	override := start + args + "<key>Program</key><string>/opt/A &amp; B/agent</string>" + end
	if got, err := launchdExecutable([]byte(override)); err != nil || got != "/opt/A & B/agent" {
		t.Fatalf("Program override gave %q, %v", got, err)
	}

	for _, invalid := range []string{start, start + end, "<plist><dict>" + args + end, start + args + "<key>Program</key>" + end} {
		if got, err := launchdExecutable([]byte(invalid)); err == nil {
			t.Errorf("accepted %q as %q", invalid, got)
		}
	}
}
