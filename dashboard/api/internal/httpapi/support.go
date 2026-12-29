package httpapi

import (
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"path"
	"strings"
	"sync"
	"time"
)

// --- Sign-in throttling ------------------------------------------------------

// loginLimiter caps failed sign-in attempts per source address.
//
// There is one administrator account and no lockout, so without this the login
// endpoint is an online password oracle that answers as fast as bcrypt allows.
// Successful sign-ins clear the counter, so an operator who mistypes a few
// times and then gets it right is not punished.
type loginLimiter struct {
	max    int
	window time.Duration

	mu       sync.Mutex
	attempts map[string]*attemptRecord
}

type attemptRecord struct {
	count int
	first time.Time
}

func newLoginLimiter(max int, window time.Duration) *loginLimiter {
	return &loginLimiter{
		max:      max,
		window:   window,
		attempts: map[string]*attemptRecord{},
	}
}

func (l *loginLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.sweep()

	record, ok := l.attempts[ip]
	if !ok {
		return true
	}
	if time.Since(record.first) > l.window {
		delete(l.attempts, ip)
		return true
	}
	return record.count < l.max
}

func (l *loginLimiter) fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	record, ok := l.attempts[ip]
	if !ok || time.Since(record.first) > l.window {
		l.attempts[ip] = &attemptRecord{count: 1, first: time.Now()}
		return
	}
	record.count++
}

func (l *loginLimiter) reset(ip string) {
	l.mu.Lock()
	delete(l.attempts, ip)
	l.mu.Unlock()
}

// sweep drops expired records so the map cannot grow without bound under a
// distributed guessing attempt. Callers hold the lock.
func (l *loginLimiter) sweep() {
	if len(l.attempts) < 1024 {
		return
	}
	for ip, record := range l.attempts {
		if time.Since(record.first) > l.window {
			delete(l.attempts, ip)
		}
	}
}

// --- Client address resolution -----------------------------------------------

// forwardedFor is the one supported header that is a list rather than a single
// address, and the default because it is what most reverse proxies append to.
const forwardedFor = "X-Forwarded-For"

// clientResolver decides which address a request is attributed to.
//
// A forwarding header is text any client can send, so believing it from anyone
// trusts whoever sent the request. That address is what the sign-in throttle
// counts against and what the audit entry records as the author of an
// administrative change, which makes believing it worth two things to an
// attacker: an unlimited password oracle, and a forged provenance sealed into
// the hash chain as though it were evidence.
//
// No trusted networks means believe nobody — correct whenever clients reach the
// dashboard directly, and the default for that reason. Behind an edge, list the
// edge's networks and name the header that edge writes. The two settings are
// the proxy's own, so both components attribute a request to the same address.
// See OS_TRUSTED_PROXY and OS_REAL_IP_HEADER in deploy/.env.example.
type clientResolver struct {
	trusted []netip.Prefix
	// header carries the client's address. Empty means X-Forwarded-For.
	header string
}

func (c clientResolver) trusts(addr netip.Addr) bool {
	for _, prefix := range c.trusted {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// clientIP returns the address to attribute a request to.
//
// The header is read only when the connection comes from a trusted network, and
// only the configured one: falling back from a missing X-Real-IP to
// X-Forwarded-For would let whoever can suppress the first choose the second.
func (c clientResolver) clientIP(r *http.Request) string {
	peer, err := parseAddr(peerHost(r))
	if err != nil {
		return peerHost(r)
	}
	if !c.trusts(peer) {
		return peer.String()
	}

	header := c.header
	if header == "" {
		header = forwardedFor
	}
	values := r.Header.Values(header)

	if strings.EqualFold(header, forwardedFor) {
		// Repeated headers are one list, in order (RFC 9110 §5.3). Reading
		// only the first would drop the end the edge appended to.
		return c.fromList(strings.Join(values, ","), peer)
	}

	// Any other header holds exactly one address, written by the edge. More
	// than one value means something other than the edge had a say in it.
	if len(values) != 1 {
		return peer.String()
	}
	client, err := parseAddr(values[0])
	if err != nil {
		return peer.String()
	}
	return client.String()
}

// fromList walks a forwarded list from the right — the end an edge appends to —
// and returns the first address outside the trusted set. Anything further left
// was supplied by a party that was already untrusted at that point, so it is
// never reached. A malformed entry ends the walk rather than being stepped
// over: past it there is nothing but attacker-controlled text.
//
// The walk is only right when every hop of the edge is in the trusted set. An
// edge that also appends a public address of its own, as Railway's does, makes
// this return that hop; there the answer is a single-address header.
func (c clientResolver) fromList(list string, peer netip.Addr) string {
	entries := strings.Split(list, ",")
	for i := len(entries) - 1; i >= 0; i-- {
		if strings.TrimSpace(entries[i]) == "" {
			continue
		}
		addr, err := parseAddr(entries[i])
		if err != nil {
			break
		}
		if !c.trusts(addr) {
			return addr.String()
		}
	}
	return peer.String()
}

// parseAddr parses an address and reduces an IPv4-mapped IPv6 one to IPv4. A
// dual-stack listener reports an IPv4 peer as ::ffff:100.64.0.3, which no IPv4
// prefix contains, so without this the edge would never be recognised — and
// one client written two ways would get two throttle counters.
func parseAddr(value string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return netip.Addr{}, err
	}
	return addr.Unmap(), nil
}

// peerHost is the address that actually opened the connection — the only one
// no client can choose.
func peerHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// --- CIDR --------------------------------------------------------------------

// parsePrefix normalises an access-list entry. It accepts a CIDR or a bare
// address, and masks off host bits so that 203.0.113.7/24 is stored as the
// range it actually means rather than as a prefix that never matches.
//
// It mirrors rules.ParsePrefix, which lives in the engine's tree and cannot be
// imported from here.
func parsePrefix(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("cidr is required")
	}

	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix.Masked().String(), nil
	}

	addr, err := netip.ParseAddr(value)
	if err != nil {
		return "", fmt.Errorf("%q is neither an IP address nor a CIDR range", value)
	}
	return netip.PrefixFrom(addr, addr.BitLen()).String(), nil
}

// --- Static assets -----------------------------------------------------------

// spaHandler serves the built React application.
//
// Anything that is not a real file falls back to index.html, so a deep link the
// operator bookmarked (/events, /forensics) is handed to the client-side router
// instead of returning 404.
func (s *Server) spaHandler() http.Handler {
	files := http.FileServer(http.FS(s.spa))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if name == "" {
			name = "index.html"
		}

		if _, err := fs.Stat(s.spa, name); err != nil {
			s.serveIndex(w, r)
			return
		}

		// Hashed asset filenames change whenever their content changes, so they
		// can be cached hard. index.html must not be, or a browser keeps
		// loading an old build's asset names after an upgrade.
		if strings.HasPrefix(name, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	})
}

func (s *Server) serveIndex(w http.ResponseWriter, r *http.Request) {
	index, err := fs.ReadFile(s.spa, "index.html")
	if err != nil {
		http.Error(w, "dashboard assets are missing from this build", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeContent(w, r, "index.html", time.Time{}, strings.NewReader(string(index)))
}

// --- Middleware --------------------------------------------------------------

// securityHeaders hardens the dashboard itself.
//
// The dashboard renders attacker-controlled strings — the paths and payload
// excerpts of blocked requests. React escapes them, but a content security
// policy is the second lock: a protection tool that can be turned against its
// operator through the very payloads it caught would be a poor one.
func securityHeaders(next http.Handler) http.Handler {
	const csp = "default-src 'self'; " +
		"script-src 'self'; " +
		"style-src 'self' 'unsafe-inline'; " +
		"img-src 'self' data:; " +
		"connect-src 'self' ws: wss:; " +
		"frame-ancestors 'none'; " +
		"base-uri 'self'; " +
		"form-action 'self'"

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}
