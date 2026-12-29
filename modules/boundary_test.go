package modules

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

const mod = "github.com/kazuhahub/rackbook"

// deps lists the packages of this module that pkg imports, directly or not.
func deps(t *testing.T, pkg string) []string {
	t.Helper()
	return depsFor(t, "", pkg)
}

// depsFor is deps for a build on the given operating system ("" = this one).
func depsFor(t *testing.T, goos, pkg string) []string {
	t.Helper()
	cmd := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}", pkg)
	if goos != "" {
		cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps %s: %v\n%s", pkg, err, out)
	}
	var own []string
	for _, p := range strings.Fields(string(out)) {
		if p == mod || strings.HasPrefix(p, mod+"/") {
			own = append(own, p)
		}
	}
	return own
}

// The rackbook binary must not contain module code, and a module must reach
// Rackbook only through the public HTTP API, never through internal packages.
func TestBoundary(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("SKIPPED: the go command is not on PATH")
	}
	for _, p := range deps(t, mod+"/cmd/rackbook") {
		if strings.HasPrefix(p, mod+"/modules") || strings.HasPrefix(p, mod+"/cmd/rackbook-") {
			t.Errorf("cmd/rackbook imports module code: %s", p)
		}
	}
	for _, m := range []string{"cmd/rackbook-entra", "cmd/rackbook-notify", "cmd/rackbook-certs"} {
		for _, p := range deps(t, mod+"/"+m) {
			if strings.HasPrefix(p, mod+"/internal") || p == mod+"/web" {
				t.Errorf("%s imports %s; modules use only the public HTTP API", m, p)
			}
		}
	}
}

// The hub and the agent (cmd/infra-hub, cmd/infra-agent, internal/fleet) are
// separate programs with their own trust level: the agent runs as root on
// every machine. The console and the modules must never contain their code,
// and they must not contain the console's.
func TestFleetBoundary(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("SKIPPED: the go command is not on PATH")
	}
	fleet := func(p string) bool {
		return p == mod+"/internal/fleet" || strings.HasPrefix(p, mod+"/internal/fleet/") ||
			strings.HasPrefix(p, mod+"/cmd/infra-")
	}
	for _, m := range []string{"cmd/rackbook", "cmd/rackbook-entra", "cmd/rackbook-notify", "cmd/rackbook-certs", "web", "modsettings"} {
		// For Linux, the one system the hub and agent packages exist on.
		for _, p := range depsFor(t, "linux", mod+"/"+m) {
			if fleet(p) {
				t.Errorf("%s imports hub or agent code: %s", m, p)
			}
		}
	}
	// The two programs and every package under internal/fleet, test helpers included.
	for _, m := range []string{"cmd/infra-hub", "cmd/infra-agent", "internal/fleet/..."} {
		for _, p := range depsFor(t, "linux", mod+"/"+m) {
			if !fleet(p) {
				t.Errorf("%s imports %s; the hub and the agent use only internal/fleet", m, p)
			}
		}
	}
}

// modsettings is the one package both sides share, so it must stay free of
// Rackbook's other packages.
func TestSharedSettingsAreSelfContained(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("SKIPPED: the go command is not on PATH")
	}
	for _, p := range deps(t, mod+"/modsettings") {
		if p != mod+"/modsettings" {
			t.Errorf("modsettings imports %s", p)
		}
	}
	for _, m := range []string{"cmd/rackbook", "cmd/rackbook-entra", "cmd/rackbook-notify", "cmd/rackbook-certs"} {
		found := false
		for _, p := range deps(t, mod+"/"+m) {
			found = found || p == mod+"/modsettings"
		}
		if !found {
			t.Errorf("%s does not use modsettings", m)
		}
	}
}

// The tests of the hub and the agent drive them with Rackbook's console client, the one package outside internal/fleet
// they may import: it is what keeps the two sides of docs/fleet/console.md from drifting apart.
func TestFleetTestsUseOnlyTheConsoleClient(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("SKIPPED: the go command is not on PATH")
	}
	cmd := exec.Command("go", "list", "-test", "-deps", "-f", "{{.ImportPath}}", mod+"/internal/fleet/...")
	cmd.Env = append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -test -deps: %v\n%s", err, out)
	}
	for _, p := range strings.Fields(string(out)) {
		// "pkg [pkg.test]" variants carry a suffix after a space; Fields has split it off, so match on the path alone.
		if p != mod && !strings.HasPrefix(p, mod+"/") {
			continue
		}
		if p == mod+"/internal/fleet" || strings.HasPrefix(p, mod+"/internal/fleet/") || strings.HasPrefix(p, mod+"/cmd/infra-") ||
			p == mod+"/internal/infraconsole" || p == mod+"/modsettings" {
			continue
		}
		if strings.HasPrefix(p, "[") {
			continue
		}
		t.Errorf("the fleet's tests import %s; only internal/infraconsole is allowed besides internal/fleet", p)
	}
}

// The console client is shared by Rackbook and the fleet's tests, so it uses nothing of Rackbook.
func TestConsoleClientIsSelfContained(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("SKIPPED: the go command is not on PATH")
	}
	for _, goos := range []string{"", "linux", "windows"} {
		for _, p := range depsFor(t, goos, mod+"/internal/infraconsole") {
			if p != mod+"/internal/infraconsole" {
				t.Errorf("internal/infraconsole imports %s (GOOS=%q)", p, goos)
			}
		}
	}
}
