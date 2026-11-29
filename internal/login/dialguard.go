package login

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// The provider's URLs (its discovery document, its keys, its token endpoint) come from rackbook.yml, or, in a test sign-in, from what an
// administrator typed, and the server fetches them. One policy covers the live provider and a test: the connection is refused when its
// destination, as it is when the connection is made (so a name that resolves there and a DNS rebinding are refused too), is a link-local or a
// cloud metadata address: 169.254.0.0/16 (AWS, GCP, Azure, DigitalOcean, OpenStack), fe80::/10, fd00:ec2::/64 (AWS over IPv6),
// 100.100.100.200 (Alibaba Cloud), 192.0.0.192 (Oracle Cloud), 168.63.129.16 (Azure's wire server), and the unspecified and multicast addresses.
// Private, loopback, unique-local and carrier-grade NAT (100.64.0.0/10, Tailscale's) addresses are allowed: an identity provider on a LAN, on a
// tailnet or beside the server is ordinary. The environment's proxy is honoured, as it is for any other client; the dial is then to the proxy,
// which decides what it reaches.

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fd00:ec2::/64"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("192.0.0.192/32"),
	netip.MustParsePrefix("168.63.129.16/32"),
}

// errBlockedAddress is the refusal; the text names no address.
var errBlockedAddress = errors.New("the connection is refused: link-local and cloud metadata addresses are not reachable from here")

// refusedAddress says the policy refuses to connect to ip.
func refusedAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// dialControl is net.Dialer.Control: it runs with the address about to be connected to.
func dialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return err
	}
	if refusedAddress(ip) {
		return errBlockedAddress
	}
	return nil
}

// guardedClient is base (or a default client) with its connections made through the policy. A client whose transport is not an *http.Transport
// is returned as it is.
func guardedClient(base *http.Client) *http.Client {
	var tr *http.Transport
	out := &http.Client{Timeout: 30 * time.Second}
	if base != nil {
		c := *base
		out = &c
		t, ok := base.Transport.(*http.Transport)
		if base.Transport != nil && !ok {
			return base
		}
		if ok {
			tr = t.Clone()
		}
	}
	if tr == nil {
		tr = http.DefaultTransport.(*http.Transport).Clone() // its Proxy is ProxyFromEnvironment
	}
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: dialControl}
	tr.DialContext = d.DialContext
	out.Transport = tr
	return out
}
