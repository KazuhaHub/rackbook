package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/modsettings"
)

// listen serves each connection with handle and returns the address.
func listen(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var conns []net.Conn
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				handle(c)
			}()
		}
	}()
	t.Cleanup(func() {
		l.Close()
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return l.Addr().String()
}

// tlsServer completes handshakes and reports the server name each client asked for.
func tlsServer(t *testing.T, conf *tls.Config) (address string, sni func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	conf = conf.Clone()
	certs := conf.Certificates
	conf.Certificates = nil
	conf.GetCertificate = func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, h.ServerName)
		return &certs[0], nil
	}
	address = listen(t, func(c net.Conn) {
		s := tls.Server(c, conf)
		if s.Handshake() == nil {
			var b [1]byte
			_, _ = s.Read(b[:]) // until the client goes away
		}
	})
	return address, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(seen)
	}
}

// testChecker resolves names from hosts and connects every IP address to the
// server listed for it, so that no test reaches a real host.
func testChecker(hosts map[string][]string, servers map[string]string) (c *checker, lookups, dialed func() []string) {
	c = newChecker([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	c.retry = time.Millisecond
	var mu sync.Mutex
	var asked, addresses []string
	c.resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, host)
		if len(hosts[host]) == 0 {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		var out []netip.Addr
		for _, a := range hosts[host] {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
	c.dial = func(ctx context.Context, address string) (net.Conn, error) {
		mu.Lock()
		addresses = append(addresses, address)
		mu.Unlock()
		ip, _, _ := net.SplitHostPort(address)
		to, ok := servers[ip]
		if !ok {
			return nil, &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ENETUNREACH)}
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", to)
	}
	get := func(l *[]string) func() []string {
		return func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(*l) }
	}
	return c, get(&asked), get(&addresses)
}

func one(t *testing.T, c *checker, o modsettings.CertOnline) reading {
	t.Helper()
	r := c.check(context.Background(), o)
	if len(r) != 1 {
		t.Fatalf("%d readings", len(r))
	}
	return r[0]
}

func TestOnlineReadsTheChainAndSendsTheServerName(t *testing.T) {
	ca := newCA(t, "Example R1", "Example Trust")
	leaf := issue(t, ca, certSpec{cn: "example.org", names: []string{"example.org"}})
	address, sni := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{leaf.served(ca)}})
	c, lookups, dialed := testChecker(map[string][]string{"www.example.org": {"127.0.0.1"}, "origin.example.org": {"127.0.0.1"}}, map[string]string{"127.0.0.1": address})

	r := one(t, c, modsettings.CertOnline{Host: "www.example.org"})
	if r.code != "" || len(r.chain) != 2 || !r.chain[0].Equal(leaf.cert) || r.address != "127.0.0.1" || r.target != "www.example.org:443" {
		t.Fatalf("%+v", r)
	}
	// resolved once, and the checked address is what is dialled
	if !slices.Equal(lookups(), []string{"www.example.org"}) || !slices.Equal(dialed(), []string{"127.0.0.1:443"}) {
		t.Fatalf("lookups %v, dialled %v", lookups(), dialed())
	}
	one(t, c, modsettings.CertOnline{Host: "www.example.org", Connect: "origin.example.org", ServerName: "other.example.org", Port: 8443})
	one(t, c, modsettings.CertOnline{Host: "127.0.0.1"})
	if got := sni(); !slices.Equal(got, []string{"www.example.org", "other.example.org", ""}) {
		t.Fatalf("server names %q (none for an IP address)", got)
	}
	if r := one(t, c, modsettings.CertOnline{Host: "gone.example.org"}); r.code != modsettings.ErrDNS {
		t.Fatalf("%+v", r)
	}
}

func TestOnlineServerThatWantsAClientCertificate(t *testing.T) {
	leaf := issue(t, nil, certSpec{cn: "example.org", names: []string{"example.org"}})
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		address, _ := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{leaf.served()}, ClientAuth: tls.RequireAnyClientCert, MinVersion: version, MaxVersion: version})
		c, _, _ := testChecker(nil, map[string]string{"127.0.0.1": address})
		if r := one(t, c, modsettings.CertOnline{Host: "127.0.0.1"}); r.code != "" || r.leaf() == nil {
			t.Errorf("TLS %x: %+v", version, r)
		}
	}
}

// A certificate is public: a server that cannot sign with its key shows nothing.
func TestOnlineNeedsProofOfTheKey(t *testing.T) {
	leaf := issue(t, nil, certSpec{cn: "example.org", names: []string{"example.org"}})
	stranger := issue(t, nil, certSpec{cn: "example.org"})
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		forged := tls.Certificate{Certificate: [][]byte{leaf.cert.Raw}, PrivateKey: stranger.key}
		for _, auth := range []tls.ClientAuthType{tls.NoClientCert, tls.RequireAnyClientCert} {
			address, _ := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{forged}, ClientAuth: auth, MinVersion: version, MaxVersion: version})
			c, _, _ := testChecker(nil, map[string]string{"127.0.0.1": address})
			if r := one(t, c, modsettings.CertOnline{Host: "127.0.0.1"}); r.code == "" || r.chain != nil {
				t.Errorf("TLS %x, client auth %v: a certificate without its key was accepted", version, auth)
			}
		}
	}
}

func TestOnlineSeveralAddresses(t *testing.T) {
	a, b := issue(t, nil, certSpec{cn: "a.example.org"}), issue(t, nil, certSpec{cn: "b.example.org"})
	first, _ := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{a.served()}})
	second, _ := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{b.served()}})
	hosts := map[string][]string{"two.example.org": {"127.0.0.1", "::ffff:127.0.0.2", "127.0.0.1"}, "v6.example.org": {"127.0.0.1", "2001:db8::1"},
		"only6.example.org": {"2001:db8::1"}, "mixed.example.org": {"127.0.0.1", "169.254.169.254"}}
	c, _, dialed := testChecker(hosts, map[string]string{"127.0.0.1": first, "127.0.0.2": second})

	r := c.check(context.Background(), modsettings.CertOnline{Host: "two.example.org"})
	if len(r) != 2 || !r[0].leaf().Equal(a.cert) || !r[1].leaf().Equal(b.cert) || r[1].address != "127.0.0.2" {
		t.Fatalf("%+v", r)
	}
	// IPv6 without a route is skipped when another address was read, and only then
	r = c.check(context.Background(), modsettings.CertOnline{Host: "v6.example.org"})
	if len(r) != 2 || r[0].leaf() == nil || !r[1].skipped || r[1].code != "" {
		t.Fatalf("%+v", r)
	}
	if r := one(t, c, modsettings.CertOnline{Host: "only6.example.org"}); r.skipped || r.code != modsettings.ErrOther {
		t.Fatalf("%+v", r)
	}
	r = c.check(context.Background(), modsettings.CertOnline{Host: "mixed.example.org"})
	if len(r) != 2 || r[1].code != modsettings.ErrAddressNotAllowed || slices.Contains(dialed(), "169.254.169.254:443") {
		t.Fatalf("%+v %v", r, dialed())
	}
}

func TestOnlineErrors(t *testing.T) {
	plain := listen(t, func(c net.Conn) {
		var b [64]byte
		_, _ = c.Read(b[:])
		_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		_, _ = io.Copy(io.Discard, c) // closing with unread data would reset the connection
	})
	silent := listen(t, func(c net.Conn) {
		var b [4096]byte
		for {
			if _, err := c.Read(b[:]); err != nil {
				return
			}
		}
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().String()
	l.Close()

	c, _, dialed := testChecker(nil, map[string]string{"127.0.0.1": plain, "127.0.0.2": closed, "127.0.0.3": silent})
	if r := one(t, c, modsettings.CertOnline{Host: "127.0.0.1"}); r.code != modsettings.ErrNotTLS {
		t.Errorf("plain text: %q", r.code)
	}
	if len(dialed()) != 2 {
		t.Errorf("one retry: %v", dialed())
	}
	if r := one(t, c, modsettings.CertOnline{Host: "127.0.0.2"}); r.code != modsettings.ErrRefused {
		t.Errorf("closed port: %q", r.code)
	}
	c.timeout = 200 * time.Millisecond // the server never answers, so this only sets how long the test takes
	if r := one(t, c, modsettings.CertOnline{Host: "127.0.0.3"}); r.code != modsettings.ErrTimeout {
		t.Errorf("silent server: %q", r.code)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := c.check(ctx, modsettings.CertOnline{Host: "127.0.0.3"}); r[0].code != modsettings.ErrNotFinished {
		t.Errorf("out of time: %q", r[0].code)
	}
	if errorCode(errors.New("x")) != modsettings.ErrOther {
		t.Error("other")
	}
}

func TestAllowedAddr(t *testing.T) {
	loop := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	everything := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	for a, want := range map[string][2]bool{ // with loopback only, with every range listed
		"192.0.2.10": {true, true}, "2001:db8::1": {true, true},
		"127.0.0.1": {true, true}, "::1": {true, true},
		"10.1.2.3": {false, true}, "172.16.0.1": {false, true}, "192.168.1.1": {false, true}, "fd12::1": {false, true}, "100.64.0.1": {false, true},
		"0.0.0.0": {false, false}, "::": {false, false}, "0.1.2.3": {false, false}, "224.0.0.1": {false, false}, "ff02::1": {false, false},
		"255.255.255.255": {false, false}, "169.254.169.254": {false, false}, "fe80::1": {false, false},
		"fd00:ec2::254": {false, false}, "100.100.100.200": {false, false},
		// IPv6 that carries an IPv4 address: NAT64, 6to4, IPv4-compatible
		"64:ff9b::a9fe:a9fe": {false, false}, "64:ff9b::7f00:1": {true, true}, "64:ff9b::a01:203": {false, true}, "64:ff9b::c000:20a": {true, true},
		"64:ff9b:1::c000:20a": {false, false}, "2002:a9fe:a9fe::1": {false, false}, "2002:c0a8:101::1": {false, true}, "2002:c000:20a::1": {true, true},
		"::a9fe:a9fe": {false, false}, "::a01:203": {false, true},
	} {
		addr := netip.MustParseAddr(a)
		if got := [2]bool{allowedAddr(addr, loop), allowedAddr(addr, everything)}; got != want {
			t.Errorf("%s: %v, want %v", a, got, want)
		}
	}
	// an IPv4 address written as IPv6 is judged as IPv4
	c, _, dialed := testChecker(map[string][]string{"sly.example.org": {"::ffff:169.254.169.254"}}, nil)
	if r := one(t, c, modsettings.CertOnline{Host: "sly.example.org"}); r.code != modsettings.ErrAddressNotAllowed || len(dialed()) != 0 {
		t.Errorf("%+v %v", r, dialed())
	}
}
