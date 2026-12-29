package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/kazuhahub/rackbook/modsettings"
)

const (
	checkTimeout   = 10 * time.Second
	checkRetry     = 2 * time.Second
	checkParallel  = 16
	maxAddresses   = 8
	maxServedCerts = 10
)

// checker reads certificates from TLS addresses.
type checker struct {
	private []netip.Prefix // the loopback and private ranges that may be checked
	resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	dial    func(ctx context.Context, address string) (net.Conn, error)
	timeout time.Duration
	retry   time.Duration
	slots   chan struct{}
}

func newChecker(private []netip.Prefix) *checker {
	return &checker{
		private: private,
		resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		dial: func(ctx context.Context, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", address)
		},
		timeout: checkTimeout,
		retry:   checkRetry,
		slots:   make(chan struct{}, checkParallel),
	}
}

var (
	sharedRange = netip.MustParsePrefix("100.64.0.0/10")
	thisNetwork = netip.MustParsePrefix("0.0.0.0/8")
	// cloud metadata services that are not link-local
	metadataAddrs = []netip.Addr{netip.MustParseAddr("fd00:ec2::254"), netip.MustParseAddr("100.100.100.200")}
	broadcast     = netip.MustParseAddr("255.255.255.255")

	// IPv6 ranges that carry an IPv4 address, which a gateway may connect to
	nat64      = netip.MustParsePrefix("64:ff9b::/96")
	nat64Local = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFour  = netip.MustParsePrefix("2002::/16")
	v4Compat   = netip.MustParsePrefix("::/96")
)

// embeddedIPv4 is the IPv4 address inside an IPv6 address that stands for one.
func embeddedIPv4(a netip.Addr) (netip.Addr, bool) {
	b := a.As16()
	switch {
	case nat64.Contains(a), v4Compat.Contains(a) && !a.IsUnspecified() && !a.IsLoopback():
		return netip.AddrFrom4([4]byte(b[12:])), true
	case sixToFour.Contains(a):
		return netip.AddrFrom4([4]byte(b[2:6])), true
	}
	return netip.Addr{}, false
}

// allowedAddr says whether an address (already unmapped) may be checked. The
// metadata services and addresses that are not one host are never allowed;
// loopback, private and shared addresses only when the config lists them. An
// IPv6 address that carries an IPv4 one is judged as that one; the local-use
// NAT64 range, where its place is not known, is never allowed.
func allowedAddr(a netip.Addr, private []netip.Prefix) bool {
	if v4, ok := embeddedIPv4(a); ok && a.Zone() == "" {
		return allowedAddr(v4, private)
	}
	switch {
	case !a.IsValid(), a.Zone() != "", a.IsUnspecified(), a.IsMulticast(), a.IsLinkLocalUnicast(), a.IsLinkLocalMulticast(),
		a == broadcast, thisNetwork.Contains(a), nat64Local.Contains(a), slices.Contains(metadataAddrs, a):
		return false
	case a.IsLoopback(), a.IsPrivate(), sharedRange.Contains(a):
		return slices.ContainsFunc(private, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	return true
}

// check reads the certificate of one monitored address: one reading for every
// IP address the name has. The name is resolved once and the checked address is
// dialled, so DNS cannot change what is connected to in between.
func (c *checker) check(ctx context.Context, o modsettings.CertOnline) []reading {
	port := o.Port
	if port == 0 {
		port = 443
	}
	connect, serverName := o.Connect, o.ServerName
	if connect == "" {
		connect = o.Host
	}
	if serverName == "" {
		serverName = o.Host
	}
	base := reading{kind: modsettings.SourceOnline, target: net.JoinHostPort(o.Host, strconv.Itoa(port)), serverName: serverName}

	addrs, err := c.lookup(ctx, connect)
	if err != nil {
		base.code = modsettings.ErrDNS
		if ctx.Err() != nil {
			base.code = modsettings.ErrNotFinished
		}
		return []reading{base}
	}
	out := make([]reading, len(addrs))
	noRoute := make([]bool, len(addrs))
	var wg sync.WaitGroup
	for i, a := range addrs {
		out[i] = base
		out[i].address = a.String()
		if !allowedAddr(a, c.private) {
			out[i].code = modsettings.ErrAddressNotAllowed
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case c.slots <- struct{}{}:
				defer func() { <-c.slots }()
			case <-ctx.Done():
				out[i].code = modsettings.ErrNotFinished
				return
			}
			chain, err := c.read(ctx, netip.AddrPortFrom(a, uint16(port)).String(), serverName)
			if err != nil && ctx.Err() == nil {
				select {
				case <-time.After(c.retry):
					chain, err = c.read(ctx, netip.AddrPortFrom(a, uint16(port)).String(), serverName)
				case <-ctx.Done():
				}
			}
			switch {
			case err == nil:
				out[i].chain = chain
			case ctx.Err() != nil:
				out[i].code = modsettings.ErrNotFinished
			default:
				out[i].code = errorCode(err)
				noRoute[i] = a.Is6() && unroutable(err)
			}
		}()
	}
	wg.Wait()
	if slices.ContainsFunc(out, func(r reading) bool { return r.leaf() != nil }) {
		for i := range out {
			if noRoute[i] {
				out[i].skipped, out[i].code = true, ""
			}
		}
	}
	return out
}

// lookup returns the addresses of a host, unmapped, at most maxAddresses.
func (c *checker) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		lctx, cancel := context.WithTimeout(ctx, c.timeout)
		defer cancel()
		if addrs, err = c.resolve(lctx, host); err != nil {
			return nil, err
		}
	}
	var out []netip.Addr
	for _, a := range addrs {
		if a = a.Unmap(); !slices.Contains(out, a) && len(out) < maxAddresses {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no address")
	}
	return out, nil
}

var errNoCertificate = errors.New("the server sent no certificate")

// read does one TLS handshake and returns the served chain. The handshake
// accepts any certificate, so that an expired one can be read; it is verified
// afterwards. Nothing is sent after the handshake.
func (c *checker) read(ctx context.Context, address, serverName string) ([]*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	raw, err := c.dial(ctx, address)
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	var chain []*x509.Certificate
	// The server has shown that it holds the certificate's key once the handshake
	// completes, or once it asks for ours (Go checks its signature before that).
	// Anyone can send a certificate, so without that proof it says nothing.
	proven := false
	conf := &tls.Config{
		InsecureSkipVerify: true, // only to read the certificate; verifyChain judges it
		MinVersion:         tls.VersionTLS10,
		VerifyPeerCertificate: func(certs [][]byte, _ [][]*x509.Certificate) error {
			chain = nil
			for _, der := range certs[:min(len(certs), maxServedCerts)] {
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					return err
				}
				chain = append(chain, cert)
			}
			return nil
		},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			proven = true
			return &tls.Certificate{}, nil // we have none
		},
	}
	if _, err := netip.ParseAddr(serverName); err != nil {
		conf.ServerName = serverName // no SNI for an IP address
	}
	err = tls.Client(raw, conf).HandshakeContext(ctx)
	switch {
	case err != nil && !proven:
		return nil, err
	case len(chain) == 0:
		return nil, errNoCertificate
	}
	return chain, nil
}

// Windows reports socket errors with its own numbers.
const (
	wsaAddrNotAvail syscall.Errno = 10049
	wsaNetUnreach   syscall.Errno = 10051
	wsaConnRefused  syscall.Errno = 10061
	wsaHostUnreach  syscall.Errno = 10065
)

func isErrno(err error, any ...syscall.Errno) bool {
	var e syscall.Errno
	return errors.As(err, &e) && slices.Contains(any, e)
}

// unroutable says the machine has no way to the address (IPv6 without a route).
func unroutable(err error) bool {
	return isErrno(err, syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.EADDRNOTAVAIL, syscall.EAFNOSUPPORT, wsaAddrNotAvail, wsaNetUnreach, wsaHostUnreach)
}

func errorCode(err error) string {
	var plain tls.RecordHeaderError
	var timeout net.Error
	switch {
	case errors.As(err, &plain):
		return modsettings.ErrNotTLS
	case isErrno(err, syscall.ECONNREFUSED, wsaConnRefused):
		return modsettings.ErrRefused
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return modsettings.ErrTimeout
	}
	return modsettings.ErrOther
}
