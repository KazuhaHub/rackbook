package modsettings

import (
	"fmt"
	"strings"
	"testing"
)

func monitor(record string, files []string, online ...map[string]any) map[string]any {
	m := map[string]any{"record": record}
	if files != nil {
		m["files"] = files
	}
	if len(online) > 0 {
		m["online"] = online
	}
	return m
}

func certsRaw(monitors ...map[string]any) map[string]any {
	return map[string]any{"certificates": monitors}
}

func many(n int, f func(i int) map[string]any) []map[string]any {
	out := make([]map[string]any, n)
	for i := range out {
		out[i] = f(i)
	}
	return out
}

func paths(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("/srv/%s/%d.pem", prefix, i)
	}
	return out
}

func addresses(prefix string, n int) []map[string]any {
	return many(n, func(i int) map[string]any { return map[string]any{"host": fmt.Sprintf("%s-%d.example.org", prefix, i)} })
}

func TestCertsSettings(t *testing.T) {
	s, err := DecodeAndValidate(TypeCerts, map[string]any{
		"sync_at": []any{"03:00"}, "timezone": "Asia/Shanghai",
		"certificates": []any{
			monitor(" tls-www ", []string{"/srv/certs/www/fullchain.pem"}, map[string]any{"host": " www.example.org ", "connect": "127.0.0.1", "port": 443}),
			monitor("tls-ip", nil, map[string]any{"host": "2001:db8::1", "port": 8443}, map[string]any{"host": "www.example.org", "connect": "192.0.2.1"}),
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := s.(*Certs)
	if c.Certificates[0].Record != "tls-www" || c.Certificates[0].Online[0].Host != "www.example.org" || c.Certificates[0].Online[0].Port != 0 {
		t.Errorf("not normalized: %+v", c.Certificates[0])
	}
	if Map(s)["certificates"].([]any)[0].(map[string]any)["record"] != "tls-www" {
		t.Errorf("map %v", Map(s))
	}
	if empty, err := DecodeAndValidate(TypeCerts, certsRaw(), nil); err != nil || len(Map(empty)) != 0 {
		t.Errorf("no monitors: %v %v", Map(empty), err)
	}
	if got := DefaultTimes(TypeCerts); got[0] != "03:00" {
		t.Errorf("default times %v", got)
	}
}

func TestCertsRefusals(t *testing.T) {
	file := []string{"/srv/a.pem"}
	host := func(m map[string]any) map[string]any { return certsRaw(monitor("a", nil, m)) }
	cases := []struct {
		name string
		raw  map[string]any
		want string
	}{
		{"no record", certsRaw(monitor("", file)), "record id is required"},
		{"record with a newline", certsRaw(monitor("a\nb", file)), "not a record id"},
		{"no source", certsRaw(monitor("a", nil)), "at least one file or online address"},
		{"record twice", certsRaw(monitor("a", file), monitor("a", []string{"/srv/b.pem"})), "listed twice"},
		{"file twice", certsRaw(monitor("a", file), monitor("b", file)), "listed twice"},
		{"address twice", certsRaw(monitor("a", nil, map[string]any{"host": "www.example.org"}),
			monitor("b", nil, map[string]any{"host": "WWW.example.org", "port": 443})), "listed twice"},
		{"address twice by connect", certsRaw(monitor("a", nil, map[string]any{"host": "192.0.2.1", "server_name": "www.example.org"}),
			monitor("b", nil, map[string]any{"host": "www.example.org", "connect": "192.0.2.1"})), "listed twice"},
		{"too many monitors", certsRaw(many(201, func(i int) map[string]any { return monitor(fmt.Sprint(i), []string{fmt.Sprintf("/srv/%d.pem", i)}) })...), "at most 200"},
		{"too many files", certsRaw(monitor("a", paths("a", 51))), "files: at most 50"},
		{"too many addresses", certsRaw(monitor("a", nil, addresses("a", 51)...)), "online: at most 50"},
		{"too many files in total", certsRaw(many(11, func(i int) map[string]any { return monitor(fmt.Sprint(i), paths(fmt.Sprint(i), 50)) })...), "at most 500 files"},
		{"too many addresses in total", certsRaw(many(11, func(i int) map[string]any { return monitor(fmt.Sprint(i), nil, addresses(fmt.Sprint(i), 50)...) })...), "at most 500 addresses"},
		{"relative path", certsRaw(monitor("a", []string{"certs/a.pem"})), "absolute, clean path"},
		{"path with ..", certsRaw(monitor("a", []string{"/srv/../etc/a.pem"})), "absolute, clean path"},
		{"another host's file", certsRaw(monitor("a", []string{"web-1:/srv/a.pem"})), "absolute, clean path"},
		{"long path", certsRaw(monitor("a", []string{"/" + strings.Repeat("a", 500)})), "at most 500 characters"},
		{"no host", host(map[string]any{"port": 1}), "host is required"},
		{"scheme", host(map[string]any{"host": "https://www.example.org"}), "not a host name"},
		{"path in host", host(map[string]any{"host": "www.example.org/x"}), "not a host name"},
		{"port in host", host(map[string]any{"host": "www.example.org:443"}), "not a host name"},
		{"wildcard", host(map[string]any{"host": "*.example.org"}), "not a host name"},
		{"mistyped IP", host(map[string]any{"host": "192.0.2.300"}), "not a host name"},
		{"bad server name", host(map[string]any{"host": "a.example.org", "server_name": "a b"}), "server_name"},
		{"bad connect", host(map[string]any{"host": "a.example.org", "connect": "[::1]"}), "connect"},
		{"zone", host(map[string]any{"host": "fe80::1%eth0"}), "not a host name"},
		{"port", host(map[string]any{"host": "a.example.org", "port": 65536}), "between 0 and 65535"},
		{"unknown key", certsRaw(map[string]any{"record": "a", "key": "x"}), "settings:"},
		{"entra key", map[string]any{"purpose": "x"}, "unknown setting"},
		{"time", map[string]any{"sync_at": []any{"3:00"}}, "not a time of day"},
	}
	for _, c := range cases {
		_, err := DecodeAndValidate(TypeCerts, c.raw, nil)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
}

func TestCertsDetailValidate(t *testing.T) {
	one, out := 0, 1
	ok := func() *CertsDetail {
		return &CertsDetail{Certs: []CertInfo{{}}, Checks: []CertCheck{{Record: "a", State: CertOK, Cert: &one, Sources: []CertSource{{Cert: &one}}}}}
	}
	if err := ok().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*CertsDetail){
		"version":      func(d *CertsDetail) { d.Version = strings.Repeat("v", 65) },
		"record":       func(d *CertsDetail) { d.Checks[0].Record = "a\r\nb" },
		"record twice": func(d *CertsDetail) { d.Checks = append(d.Checks, d.Checks[0]) },
		"state":        func(d *CertsDetail) { d.Checks[0].State = "Bad state\n" },
		"other":        func(d *CertsDetail) { d.Checks[0].Other = "x\ny" },
		"cert":         func(d *CertsDetail) { d.Checks[0].Cert = &out },
		"source cert":  func(d *CertsDetail) { d.Checks[0].Sources[0].Cert = &out },
		"found cert":   func(d *CertsDetail) { d.Found = []CertFound{{Cert: &out}} },
		"found":        func(d *CertsDetail) { d.Found = make([]CertFound, 501) },
		"names":        func(d *CertsDetail) { d.Certs[0].Names = make([]string, 21) },
		"checks":       func(d *CertsDetail) { d.Checks = make([]CertCheck, 201) },
	} {
		d := ok()
		mut(d)
		if err := d.Validate(); err == nil {
			t.Errorf("%s must be refused", name)
		}
	}
}
