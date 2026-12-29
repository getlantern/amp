package amp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// errForbiddenTarget marks an upstream the broker refuses to contact.
var errForbiddenTarget = errors.New("forbidden upstream target")

// origin is one upstream the broker may forward to.
type origin struct {
	scheme string
	host   string // lower case, no trailing dot, no IPv6 brackets
	port   string
}

// allowlist is the set of upstream origins the broker forwards requests to.
type allowlist map[origin]struct{}

// parseAllowlist parses entries of the form scheme://host or
// scheme://host:port, with scheme http or https.
func parseAllowlist(entries []string) (allowlist, error) {
	a := make(allowlist, len(entries))
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		u, err := url.Parse(entry)
		if err != nil {
			return nil, fmt.Errorf("allowlist entry %q: %w", entry, err)
		}
		if u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("allowlist entry %q: want scheme://host[:port]", entry)
		}
		o, err := originOf(u)
		if err != nil {
			return nil, fmt.Errorf("allowlist entry %q: %w", entry, err)
		}
		if isMetadataHost(o.host) {
			return nil, fmt.Errorf("allowlist entry %q: metadata server", entry)
		}
		if ip, err := netip.ParseAddr(o.host); err == nil && blockedAddr(ip) {
			return nil, fmt.Errorf("allowlist entry %q: address %s is never reachable through the broker", entry, ip)
		}
		a[o] = struct{}{}
	}
	if len(a) == 0 {
		return nil, errors.New("upstream allowlist is empty")
	}
	return a, nil
}

func originOf(u *url.URL) (origin, error) {
	scheme := strings.ToLower(u.Scheme)
	var defaultPort string
	switch scheme {
	case "https":
		defaultPort = "443"
	case "http":
		defaultPort = "80"
	default:
		return origin{}, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return origin{}, errors.New("missing host")
	}
	// The transport converts non-ASCII names with IDNA before resolving
	// them, and some characters lower-case and IDNA-map differently, so a
	// non-ASCII name could match an entry here and resolve as another name.
	for i := range len(host) {
		if host[i] >= 0x80 {
			return origin{}, fmt.Errorf("non-ASCII host %q", host)
		}
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	port := u.Port()
	if port == "" {
		port = defaultPort
	}
	// Compare ports by value, so that :0443 means :443.
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return origin{}, fmt.Errorf("invalid port %q", port)
	}
	return origin{scheme: scheme, host: host, port: strconv.FormatUint(n, 10)}, nil
}

// allows reports whether u points at an allowlisted origin. URLs carrying
// credentials are refused: the allowlisted upstreams don't take them, and the
// transport would forward them as an Authorization header.
func (a allowlist) allows(u *url.URL) bool {
	if u == nil || u.User != nil {
		return false
	}
	o, err := originOf(u)
	if err != nil {
		return false
	}
	_, ok := a[o]
	return ok
}

// globalUnicast6 is the only IPv6 block allocated for global unicast. Every
// IPv6 address outside it is special-purpose or unallocated: loopback,
// link-local, unique local, site-local, multicast, NAT64 and other
// IPv4-embedding forms, discard-only, SRv6 SIDs.
var globalUnicast6 = netip.MustParsePrefix("2000::/3")

// blockedPrefixes are the ranges inside public-looking space that the broker
// never connects to either, beyond those the netip predicates in blockedAddr
// already cover: the IANA special-purpose ranges that aren't globally
// reachable, plus cloud platform addresses outside 169.254.0.0/16.
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),        // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),    // carrier-grade NAT (RFC 6598)
	netip.MustParsePrefix("168.63.129.16/32"), // Azure platform services (wireserver)
	netip.MustParsePrefix("192.0.0.0/24"),     // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),     // documentation (TEST-NET-1)
	netip.MustParsePrefix("192.88.99.0/24"),   // deprecated 6to4 relay anycast
	netip.MustParsePrefix("198.18.0.0/15"),    // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"),  // documentation (TEST-NET-2)
	netip.MustParsePrefix("203.0.113.0/24"),   // documentation (TEST-NET-3)
	netip.MustParsePrefix("240.0.0.0/4"),      // reserved
	netip.MustParsePrefix("2001::/23"),        // IETF protocol assignments: Teredo, benchmarking, ORCHID
	netip.MustParsePrefix("2001:db8::/32"),    // documentation
	netip.MustParsePrefix("2002::/16"),        // 6to4, embeds an IPv4 address
	netip.MustParsePrefix("3fff::/20"),        // documentation
}

// blockedAddr reports whether ip is anything but a public unicast address:
// unspecified, loopback, link-local (169.254.0.0/16, which holds the GCE
// metadata server, and fe80::/10), multicast, broadcast, RFC 1918, any IPv6
// address outside 2000::/3 (which includes unique local fc00::/7, holding the
// GCE IPv6 metadata server fd20:ce::254), or one of blockedPrefixes.
func blockedAddr(ip netip.Addr) bool {
	ip = ip.WithZone("").Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return true
	}
	if ip.Is6() && !globalUnicast6.Contains(ip) {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func isMetadataHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return host == "metadata.google.internal" || host == "metadata"
}

// resolver is the subset of *net.Resolver the broker uses.
type resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type contextDialer func(ctx context.Context, network, address string) (net.Conn, error)

// guardedDialer resolves the host itself, refuses the connection if any
// address is blocked, and connects to the vetted address directly. The name is
// never resolved a second time, so DNS rebinding cannot swap in another
// address, and every redirect hop goes through the same check. The name is
// resolved as a fully qualified name, so resolver search domains never turn
// an allowlisted name into another one.
type guardedDialer struct {
	resolver resolver
	dial     contextDialer
	// timeout bounds resolution and all connection attempts together.
	timeout time.Duration
}

func (d *guardedDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	if isMetadataHost(host) {
		return nil, fmt.Errorf("%w: %s", errForbiddenTarget, host)
	}

	var ips []netip.Addr
	// The allowlist ignores a trailing dot, so an IP literal written with
	// one must be taken as that literal too, not looked up.
	if ip, err := netip.ParseAddr(strings.TrimSuffix(host, ".")); err == nil {
		ips = []netip.Addr{ip}
	} else {
		lookupNetwork := "ip"
		switch network {
		case "tcp4":
			lookupNetwork = "ip4"
		case "tcp6":
			lookupNetwork = "ip6"
		}
		fqdn := host
		if !strings.HasSuffix(fqdn, ".") {
			fqdn += "."
		}
		if ips, err = d.resolver.LookupNetIP(ctx, lookupNetwork, fqdn); err != nil {
			return nil, err
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses for %s", host)
	}
	for _, ip := range ips {
		if blockedAddr(ip) {
			return nil, fmt.Errorf("%w: %s resolves to %s", errForbiddenTarget, host, ip)
		}
	}

	return d.dialParallel(ctx, network, port, ips)
}

// fallbackDelay is how long the first address family gets before the other
// one is tried alongside it, as in net.Dialer.
const fallbackDelay = 300 * time.Millisecond

// dialParallel races the addresses of the first address family against the
// others, started fallbackDelay later or as soon as the first family fails,
// and returns the first connection made. It follows net.Dialer's dual-stack
// fallback (RFC 6555).
func (d *guardedDialer) dialParallel(ctx context.Context, network, port string, ips []netip.Addr) (net.Conn, error) {
	var primaries, fallbacks []netip.Addr
	for _, ip := range ips {
		if ip.Unmap().Is4() == ips[0].Unmap().Is4() {
			primaries = append(primaries, ip)
		} else {
			fallbacks = append(fallbacks, ip)
		}
	}
	if len(fallbacks) == 0 {
		return d.dialSerial(ctx, network, port, primaries)
	}

	type result struct {
		conn    net.Conn
		err     error
		primary bool
	}
	returned := make(chan struct{})
	defer close(returned)
	results := make(chan result)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	race := func(primary bool, addrs []netip.Addr) {
		conn, err := d.dialSerial(ctx, network, port, addrs)
		select {
		case results <- result{conn: conn, err: err, primary: primary}:
		case <-returned:
			if conn != nil {
				_ = conn.Close()
			}
		}
	}
	go race(true, primaries)
	fallbackTimer := time.NewTimer(fallbackDelay)
	defer fallbackTimer.Stop()

	var errs []error
	for pending := 2; pending > 0; {
		select {
		case <-fallbackTimer.C:
			go race(false, fallbacks)
		case res := <-results:
			if res.err == nil {
				return res.conn, nil
			}
			errs = append(errs, res.err)
			pending--
			// The first family failed before the timer fired: start the
			// fallback now.
			if res.primary && fallbackTimer.Stop() {
				go race(false, fallbacks)
			}
		}
	}
	return nil, errors.Join(errs...)
}

// dialSerial tries addrs in turn. Each attempt gets an equal share of the
// time left, so one address that drops packets can't use up the whole budget.
func (d *guardedDialer) dialSerial(ctx context.Context, network, port string, ips []netip.Addr) (net.Conn, error) {
	var errs []error
	for i, ip := range ips {
		attemptCtx := ctx
		attemptCancel := context.CancelFunc(func() {})
		if deadline, ok := ctx.Deadline(); ok {
			share := time.Until(deadline) / time.Duration(len(ips)-i)
			attemptCtx, attemptCancel = context.WithTimeout(ctx, share)
		}
		conn, err := d.dial(attemptCtx, network, net.JoinHostPort(ip.Unmap().String(), port))
		attemptCancel()
		if err == nil {
			return conn, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(errs...)
}

// refuseBlockedSocket is a net.Dialer Control hook: it checks the address the
// socket is about to connect to, after all resolution is done.
func refuseBlockedSocket(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: unparsable dial address %q", errForbiddenTarget, address)
	}
	if blockedAddr(ap.Addr()) {
		return fmt.Errorf("%w: %s", errForbiddenTarget, ap.Addr())
	}
	return nil
}

// strippedRequestHeaders are never forwarded upstream: hop-by-hop headers and
// the headers that unlock the GCE metadata server.
var strippedRequestHeaders = []string{
	"Metadata-Flavor",
	"X-Google-Metadata-Request",
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
	"Host",
}

// sanitizeHeaders copies the client-supplied headers with canonical keys, so
// that a lower-case "metadata-flavor" can't slip past the filter, and drops
// strippedRequestHeaders plus any header named in Connection.
func sanitizeHeaders(in http.Header) http.Header {
	out := make(http.Header, len(in))
	for k, vs := range in {
		if len(vs) == 0 {
			// Keep a key without values: net/http gives some meaning, such
			// as an empty User-Agent suppressing the default one.
			if ck := http.CanonicalHeaderKey(k); out[ck] == nil {
				out[ck] = vs
			}
			continue
		}
		for _, v := range vs {
			out.Add(k, v)
		}
	}
	// Collect the names listed in both fields before deleting anything, so a
	// Connection that names Proxy-Connection can't hide its list.
	var listed []string
	for _, name := range []string{"Connection", "Proxy-Connection"} {
		for _, v := range out.Values(name) {
			for _, field := range strings.Split(v, ",") {
				if field = strings.TrimSpace(field); field != "" {
					listed = append(listed, field)
				}
			}
		}
	}
	for _, name := range listed {
		out.Del(name)
	}
	for _, name := range strippedRequestHeaders {
		out.Del(name)
	}
	return out
}
