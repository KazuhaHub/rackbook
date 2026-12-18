package config

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMCPName(t *testing.T) {
	parse := func(extra string) *Config {
		t.Helper()
		cfg, err := Parse([]byte("title: Secret Site Title\ncollections:\n  a: {file: a.yml, schema: a.json}\n"+extra), "/x/rackbook.yml")
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	for name, c := range map[string]struct{ yaml, want string }{
		"explicit, trimmed": {"auth:\n  mcp:\n    name: \"  Kazuha Hub RackBook MCP \"\n", "Kazuha Hub RackBook MCP"},
		"explicit title":    {"auth:\n  mcp:\n    name: Secret Site Title\n", "Secret Site Title"},
		"from branding":     {"branding:\n  name: Kazuha Hub\n", "Kazuha Hub MCP"},
		"title alone":       {"", "Rackbook MCP"},
		"100 multibyte":     {"auth:\n  mcp:\n    name: \"" + strings.Repeat("网", 100) + "\"\n", strings.Repeat("网", 100)},
	} {
		if got := parse(c.yaml).MCPDisplayName(); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	if got := (*Config)(nil).MCPDisplayName(); got != "Rackbook MCP" {
		t.Errorf("nil config: %q", got)
	}
	// A default that is not a valid name falls back instead of refusing the config.
	cfg := parse("")
	cfg.Branding.Name = "bad\u202ename"
	if got := cfg.MCPDisplayName(); got != "Rackbook MCP" {
		t.Errorf("bad branding: %q", got)
	}
	cfg.Branding.Name = strings.Repeat("网", 98) // 98 + " MCP" = 102 runes
	if got := cfg.MCPDisplayName(); got != "Rackbook MCP" {
		t.Errorf("long branding: %q", got)
	}
	for name, c := range map[string]struct{ name, want string }{
		"too long":   {strings.Repeat("网", 101), "100 characters"},
		"tab":        {"a\tb", "control"},
		"newline":    {"a\nb", "control"},
		"whitespace": {"   ", "empty"},
		"bidi":       {"a\u202eb", "invisible"},
		"zero width": {"a\u200bb", "invisible"},
		"line sep":   {"a\u2028b", "invisible"},
		"paragraph":  {"a\u2029b", "invisible"},
	} {
		_, err := Parse([]byte("collections:\n  a: {file: a.yml, schema: a.json}\nauth:\n  mcp:\n    name: "+strconv.Quote(c.name)+"\n"), "/x/rackbook.yml")
		if err == nil || !strings.Contains(err.Error(), "auth.mcp.name") || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// ZWNJ (Persian spelling) and ZWJ (emoji sequences) are allowed
	for _, n := range []string{"می\u200cخواهم MCP", "\U0001F469\u200d\U0001F4BB MCP"} {
		cfg, err := Parse([]byte("collections:\n  a: {file: a.yml, schema: a.json}\nauth:\n  mcp:\n    name: "+strconv.Quote(n)+"\n"), "/x/rackbook.yml")
		if err != nil {
			t.Fatalf("%q: %v", n, err)
		}
		if got := cfg.MCPDisplayName(); got != n {
			t.Errorf("%q: got %q", n, got)
		}
	}
}

func TestBuiltinIssuerConfig(t *testing.T) {
	base := "title: t\ncollections:\n  a: {file: a.yml, schema: a.json}\nauth:\n  mcp:\n"
	for name, c := range map[string]struct{ yaml, want string }{
		"needs resource":      {"    builtin_issuer: {enabled: true}\n", "resource is required"},
		"grace too long":      {"    resource: https://r.example.com/mcp\n    builtin_issuer: {enabled: true, refresh_reuse_grace: 1h}\n", "refresh_reuse_grace"},
		"allowed client http": {"    resource: https://r.example.com/mcp\n    builtin_issuer: {enabled: true, allowed_clients: [\"http://c.example/c.json\"]}\n", "allowed_clients"},
		"allowed client root": {"    resource: https://r.example.com/mcp\n    builtin_issuer: {enabled: true, allowed_clients: [\"https://c.example/\"]}\n", "allowed_clients"},
		"reserved alias":      {"    resource: https://r.example.com/mcp\n    builtin_issuer: {enabled: true}\n    trusted_issuers: [{issuer: \"https://i.example.com\", alias: rackbook}]\n", "reserved"},
	} {
		if _, err := Parse([]byte(base+c.yaml), "/x/rackbook.yml"); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	cfg, err := Parse([]byte(base+"    resource: https://r.example.com/mcp\n    builtin_issuer: {enabled: true}\n"), "/x/rackbook.yml")
	if err != nil {
		t.Fatal(err)
	}
	b := cfg.Auth.MCP.BuiltinIssuer
	if !cfg.Auth.MCP.Enabled() || b.IdleExpiryOrDefault() != 90*24*time.Hour || b.RefreshReuseGraceOrDefault() != time.Minute || !b.Registration() || len(b.AllowedClients) != 0 {
		t.Fatalf("defaults: %+v", b)
	}
	cfg, err = Parse([]byte(base+"    resource: https://r.example.com/mcp\n    builtin_issuer: {enabled: true, idle_expiry: 30d, refresh_reuse_grace: 10s, dynamic_registration: false, allowed_clients: [\"https://c.example/c.json\"], signing_key_file: /k.pem}\n"), "/x/rackbook.yml")
	if err != nil {
		t.Fatal(err)
	}
	b = cfg.Auth.MCP.BuiltinIssuer
	if b.IdleExpiryOrDefault() != 30*24*time.Hour || b.RefreshReuseGraceOrDefault() != 10*time.Second || b.Registration() || b.SigningKeyFile != "/k.pem" {
		t.Fatalf("set: %+v", b)
	}
}
