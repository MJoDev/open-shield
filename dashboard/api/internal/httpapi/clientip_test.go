package httpapi

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

// The address these tests are about is not cosmetic. It is the key the sign-in
// throttle counts against, and the author recorded on every administrative
// entry sealed into the hash chain. A client that can choose it gets an
// unlimited password oracle and a forged provenance in the audit log, so the
// rule each test holds the code to is the same one: believe the header only
// from a peer that was configured as trustworthy, and never past the first
// address that was not.

func mustPrefixes(t *testing.T, values ...string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			t.Fatalf("bad test fixture %q: %v", value, err)
		}
		out = append(out, prefix)
	}
	return out
}

func request(remoteAddr, forwarded string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/api/v1/login", nil)
	r.RemoteAddr = remoteAddr
	if forwarded != "" {
		r.Header.Set("X-Forwarded-For", forwarded)
	}
	return r
}

// With no trusted network configured the header is inert. This is the default,
// and it is what makes a direct-to-internet deployment safe out of the box.
func TestClientIPIgnoresForwardedHeaderWhenNothingIsTrusted(t *testing.T) {
	var trusted clientResolver

	got := trusted.clientIP(request("198.51.100.7:51234", "203.0.113.99"))
	if got != "198.51.100.7" {
		t.Fatalf("clientIP = %q, want the peer address 198.51.100.7", got)
	}
}

// The regression this whole change exists for: an attacker sending a forged
// header from an untrusted address must not be able to pick their own identity,
// or every failed sign-in lands in a fresh throttle bucket.
func TestClientIPRejectsForgedHeaderFromUntrustedPeer(t *testing.T) {
	trusted := clientResolver{trusted: mustPrefixes(t, "100.64.0.0/10")}

	got := trusted.clientIP(request("198.51.100.7:51234", "203.0.113.99"))
	if got != "198.51.100.7" {
		t.Fatalf("clientIP = %q, want 198.51.100.7: a peer outside the trusted "+
			"networks must not be able to name itself", got)
	}
}

func TestClientIPTrustsForwardedHeaderFromTrustedPeer(t *testing.T) {
	trusted := clientResolver{trusted: mustPrefixes(t, "100.64.0.0/10")}

	got := trusted.clientIP(request("100.64.0.3:51234", "203.0.113.99"))
	if got != "203.0.113.99" {
		t.Fatalf("clientIP = %q, want 203.0.113.99", got)
	}
}

// The walk runs right to left, so entries a client prepended before the edge
// appended the real address are never reached.
func TestClientIPTakesTheRightmostUntrustedEntry(t *testing.T) {
	trusted := clientResolver{trusted: mustPrefixes(t, "100.64.0.0/10")}

	got := trusted.clientIP(request(
		"100.64.0.3:51234",
		"203.0.113.1, 198.51.100.7, 100.64.0.9",
	))
	if got != "198.51.100.7" {
		t.Fatalf("clientIP = %q, want 198.51.100.7: the walk must stop at the "+
			"first untrusted address from the right, not run to the left end", got)
	}
}

// A header that is entirely trusted names nobody, so the peer stands.
func TestClientIPFallsBackToPeerWhenEveryEntryIsTrusted(t *testing.T) {
	trusted := clientResolver{trusted: mustPrefixes(t, "100.64.0.0/10")}

	got := trusted.clientIP(request("100.64.0.3:51234", "100.64.0.9, 100.64.0.4"))
	if got != "100.64.0.3" {
		t.Fatalf("clientIP = %q, want the peer 100.64.0.3", got)
	}
}

// Garbage is not evidence. Walking past it would mean reading whatever an
// attacker put to its left.
func TestClientIPStopsAtAMalformedEntry(t *testing.T) {
	trusted := clientResolver{trusted: mustPrefixes(t, "100.64.0.0/10")}

	got := trusted.clientIP(request("100.64.0.3:51234", "203.0.113.1, not-an-address"))
	if got != "100.64.0.3" {
		t.Fatalf("clientIP = %q, want the peer 100.64.0.3: a malformed entry "+
			"must end the walk rather than be stepped over", got)
	}
}

func TestClientIPHandlesIPv6Peers(t *testing.T) {
	trusted := clientResolver{trusted: mustPrefixes(t, "fd00::/8")}

	got := trusted.clientIP(request("[fd00::1]:51234", "203.0.113.99"))
	if got != "203.0.113.99" {
		t.Fatalf("clientIP = %q, want 203.0.113.99", got)
	}
}

// An absent header is the common case for a trusted peer that did not add one.
func TestClientIPUsesPeerWhenHeaderIsAbsent(t *testing.T) {
	trusted := clientResolver{trusted: mustPrefixes(t, "100.64.0.0/10")}

	got := trusted.clientIP(request("100.64.0.3:51234", ""))
	if got != "100.64.0.3" {
		t.Fatalf("clientIP = %q, want 100.64.0.3", got)
	}
}

// --- Behind Railway ----------------------------------------------------------
//
// Railway's edge connects from 100.64.0.0/10, appends a public address of its
// own to X-Forwarded-For, and writes the client's address in X-Real-IP. The
// appended address rotates between requests, which is what these pin down.

func railway(t *testing.T) clientResolver {
	t.Helper()
	return clientResolver{trusted: mustPrefixes(t, "100.64.0.0/10"), header: "X-Real-IP"}
}

func railwayRequest(edgeHop string) *http.Request {
	r := request("100.64.0.3:51234", "203.0.113.50, "+edgeHop)
	r.Header.Set("X-Real-IP", "203.0.113.50")
	return r
}

func TestClientIPIsStableAcrossRotatingEdgeHops(t *testing.T) {
	resolver := railway(t)

	for _, hop := range []string{"152.233.23.193", "152.233.23.194"} {
		if got := resolver.clientIP(railwayRequest(hop)); got != "203.0.113.50" {
			t.Errorf("clientIP behind hop %s = %q, want the client 203.0.113.50", hop, got)
		}
	}
}

// Why Railway needs the other header: the list walk is behaving as designed
// here, and what it finds is the edge.
func TestForwardedListNamesTheEdgeWhenItAppendsAPublicHop(t *testing.T) {
	resolver := clientResolver{trusted: mustPrefixes(t, "100.64.0.0/10")}

	if got := resolver.clientIP(railwayRequest("152.233.23.194")); got != "152.233.23.194" {
		t.Fatalf("clientIP = %q, want the edge hop 152.233.23.194", got)
	}
}

// The edge overwrites X-Real-IP, so a client's forgery survives only in the
// left of X-Forwarded-For, which must have no say.
func TestClientIPIgnoresForgedForwardedForWhenUsingXRealIP(t *testing.T) {
	r := railwayRequest("152.233.23.194")
	r.Header.Set("X-Forwarded-For", "192.0.2.66, 203.0.113.50, 152.233.23.194")

	if got := railway(t).clientIP(r); got != "203.0.113.50" {
		t.Fatalf("clientIP = %q, want 203.0.113.50", got)
	}
}

// Outside Railway nothing overwrites X-Real-IP, so from any other peer — or
// with no trusted network at all — it is the client's own claim.
func TestClientIPRejectsForgedXRealIPFromUntrustedPeer(t *testing.T) {
	for name, resolver := range map[string]clientResolver{
		"edge declared":   railway(t),
		"nothing trusted": {header: "X-Real-IP"},
	} {
		r := request("198.51.100.7:51234", "192.0.2.66")
		r.Header.Set("X-Real-IP", "192.0.2.66")
		if got := resolver.clientIP(r); got != "198.51.100.7" {
			t.Errorf("%s: clientIP = %q, want the peer 198.51.100.7", name, got)
		}
	}
}

// An edge that only appends to X-Forwarded-For relays a client's X-Real-IP
// untouched. The default configuration must not look at it.
func TestClientIPIgnoresXRealIPUnlessConfigured(t *testing.T) {
	resolver := clientResolver{trusted: mustPrefixes(t, "10.0.0.0/8")}
	r := request("10.0.0.1:443", "203.0.113.50")
	r.Header.Set("X-Real-IP", "192.0.2.66")

	if got := resolver.clientIP(r); got != "203.0.113.50" {
		t.Fatalf("clientIP = %q, want 203.0.113.50", got)
	}
}

// Missing, malformed or repeated, the header names nobody. Falling back to
// X-Forwarded-For would let the client pick which header is believed.
func TestClientIPFallsBackToPeerWithoutAUsableXRealIP(t *testing.T) {
	for name, values := range map[string][]string{
		"absent":    nil,
		"malformed": {"not-an-address"},
		"a list":    {"192.0.2.66, 203.0.113.50"},
		"repeated":  {"192.0.2.66", "203.0.113.50"},
	} {
		r := request("100.64.0.3:51234", "192.0.2.66")
		for _, value := range values {
			r.Header.Add("X-Real-IP", value)
		}
		if got := railway(t).clientIP(r); got != "100.64.0.3" {
			t.Errorf("%s: clientIP = %q, want the peer 100.64.0.3", name, got)
		}
	}
}

// A dual-stack listener reports IPv4 peers in mapped form.
func TestClientIPUnmapsIPv4MappedAddresses(t *testing.T) {
	r := railwayRequest("152.233.23.194")
	r.RemoteAddr = "[::ffff:100.64.0.3]:51234"
	r.Header.Set("X-Real-IP", "::ffff:203.0.113.50")

	if got := railway(t).clientIP(r); got != "203.0.113.50" {
		t.Fatalf("clientIP = %q, want 203.0.113.50", got)
	}
}

// Two X-Forwarded-For lines are one list. Reading only the first would return
// the client's line and never reach the one the edge added.
func TestClientIPJoinsRepeatedForwardedForHeaders(t *testing.T) {
	resolver := clientResolver{trusted: mustPrefixes(t, "10.0.0.0/8")}
	r := request("10.0.0.1:443", "192.0.2.66")
	r.Header.Add("X-Forwarded-For", "203.0.113.50")

	if got := resolver.clientIP(r); got != "203.0.113.50" {
		t.Fatalf("clientIP = %q, want 203.0.113.50", got)
	}
}
