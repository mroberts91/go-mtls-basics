// Package tlsutil has helpers for inspecting and authorizing TLS / mTLS
// connections: readable connection and certificate summaries, a
// VerifyConnection policy, VerifyPeerCertificate callbacks, a handshake with
// a timeout, and an explanation of common handshake errors.
//
// Server wiring:
//
//	policy := tlsutil.Policy{AllowedCNs: []string{"client-01"}}
//	cfg := &tls.Config{
//		Certificates: []tls.Certificate{serverCert},
//		ClientCAs:    pool,
//		ClientAuth:   tls.RequireAndVerifyClientCert,
//		MinVersion:   tls.VersionTLS13,
//		VerifyConnection: policy.VerifyConnection, // authorization: WHO may connect
//	}
//
//	// in handle():
//	tc, err := tlsutil.Handshake(ctx, conn, 10*time.Second)
//	if err != nil { log.Print(tlsutil.ExplainHandshakeError(err)); return }
//	log.Print(tlsutil.DescribeConn(tc.ConnectionState()))
package tlsutil

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"time"
)

// ============================================================================
// Inspection
// ============================================================================

// CertInfo is a readable summary of one certificate.
type CertInfo struct {
	Subject        string
	Issuer         string
	Serial         string // hex
	DNSNames       []string
	IPAddresses    []string
	URIs           []string // SPIFFE IDs and similar live here
	Emails         []string
	ExtKeyUsage    []string
	IsCA           bool
	NotBefore      time.Time
	NotAfter       time.Time
	PublicKey      string // e.g. "ECDSA P-256"
	SHA256         string // fingerprint of the DER; matches `openssl x509 -fingerprint -sha256`
	SubjectKeyID   string
	AuthorityKeyID string // equals the issuer's SubjectKeyID
}

// DescribeCert summarizes a parsed certificate.
func DescribeCert(c *x509.Certificate) CertInfo {
	ci := CertInfo{
		Subject:        c.Subject.String(),
		Issuer:         c.Issuer.String(),
		Serial:         strings.ToUpper(c.SerialNumber.Text(16)),
		DNSNames:       c.DNSNames,
		Emails:         c.EmailAddresses,
		IsCA:           c.IsCA,
		NotBefore:      c.NotBefore,
		NotAfter:       c.NotAfter,
		PublicKey:      publicKeyName(c.PublicKey),
		SHA256:         Fingerprint(c),
		SubjectKeyID:   colonHex(c.SubjectKeyId),
		AuthorityKeyID: colonHex(c.AuthorityKeyId),
	}
	for _, ip := range c.IPAddresses {
		ci.IPAddresses = append(ci.IPAddresses, ip.String())
	}
	for _, u := range c.URIs {
		ci.URIs = append(ci.URIs, u.String())
	}
	for _, e := range c.ExtKeyUsage {
		ci.ExtKeyUsage = append(ci.ExtKeyUsage, ekuName(e))
	}
	return ci
}

func (ci CertInfo) String() string {
	var b strings.Builder
	line := func(k string, v any) { fmt.Fprintf(&b, "  %-12s %v\n", k+":", v) }
	line("subject", ci.Subject)
	line("issuer", ci.Issuer)
	line("serial", ci.Serial)
	if len(ci.DNSNames)+len(ci.IPAddresses)+len(ci.URIs)+len(ci.Emails) > 0 {
		sans := slices.Concat(ci.DNSNames, ci.IPAddresses, ci.URIs, ci.Emails)
		line("SANs", strings.Join(sans, ", "))
	}
	line("EKU", strings.Join(ci.ExtKeyUsage, ", "))
	line("is CA", ci.IsCA)
	line("valid", fmt.Sprintf("%s .. %s (%s left)",
		ci.NotBefore.UTC().Format(time.DateTime), ci.NotAfter.UTC().Format(time.DateTime),
		time.Until(ci.NotAfter).Round(time.Hour)))
	line("key", ci.PublicKey)
	line("sha256", ci.SHA256)
	if ci.SubjectKeyID != "" {
		line("SKID", ci.SubjectKeyID)
	}
	if ci.AuthorityKeyID != "" {
		line("AKID", ci.AuthorityKeyID)
	}
	return b.String()
}

// ConnInfo is a readable summary of a completed handshake.
type ConnInfo struct {
	Version     string // "TLS 1.3"
	CipherSuite string
	ServerName  string // SNI the client sent (server side) or asked for (client side)
	ALPN        string
	Resumed     bool
	ECHAccepted bool
	Peer        *CertInfo  // peer's leaf; nil if the peer sent no certificate
	Chains      [][]string // verified chains, leaf -> root, as subjects
}

// DescribeConn summarizes a connection state. Call it after the handshake.
func DescribeConn(cs tls.ConnectionState) ConnInfo {
	ci := ConnInfo{
		Version:     tls.VersionName(cs.Version),
		CipherSuite: tls.CipherSuiteName(cs.CipherSuite),
		ServerName:  cs.ServerName,
		ALPN:        cs.NegotiatedProtocol,
		Resumed:     cs.DidResume,
		ECHAccepted: cs.ECHAccepted,
	}
	if len(cs.PeerCertificates) > 0 {
		p := DescribeCert(cs.PeerCertificates[0])
		ci.Peer = &p
	}
	for _, chain := range cs.VerifiedChains {
		var names []string
		for _, c := range chain {
			names = append(names, c.Subject.String())
		}
		ci.Chains = append(ci.Chains, names)
	}
	return ci
}

func (ci ConnInfo) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s sni=%q alpn=%q resumed=%v ech=%v\n",
		ci.Version, ci.CipherSuite, ci.ServerName, ci.ALPN, ci.Resumed, ci.ECHAccepted)
	if ci.Peer == nil {
		b.WriteString("peer: no certificate\n")
	} else {
		b.WriteString("peer certificate:\n")
		b.WriteString(ci.Peer.String())
	}
	for i, chain := range ci.Chains {
		fmt.Fprintf(&b, "verified chain %d: %s\n", i, strings.Join(chain, " -> "))
	}
	return b.String()
}

// Fingerprint returns the SHA-256 of the certificate's DER as colon hex.
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return colonHex(sum[:])
}

// ============================================================================
// Identity in context
// ============================================================================

type peerKey struct{}

// PeerLeaf returns the peer's verified leaf certificate.
// It fails if the peer sent none or the chain was not verified.
//
// It does not check cs.HandshakeComplete: inside VerifyConnection that is
// still false, because the callback runs before the handshake finishes.
func PeerLeaf(cs tls.ConnectionState) (*x509.Certificate, error) {
	if len(cs.VerifiedChains) == 0 {
		// PeerCertificates may still be set (e.g. ClientAuth: RequireAnyClientCert),
		// but nothing vouched for it: do not use it as an identity.
		return nil, errors.New("peer certificate not verified")
	}
	return cs.VerifiedChains[0][0], nil
}

// WithPeer stores the peer's identity in ctx for code further down the call chain.
func WithPeer(ctx context.Context, cs tls.ConnectionState) (context.Context, error) {
	leaf, err := PeerLeaf(cs)
	if err != nil {
		return ctx, err
	}
	return context.WithValue(ctx, peerKey{}, DescribeCert(leaf)), nil
}

// PeerFromContext returns the identity stored by WithPeer.
func PeerFromContext(ctx context.Context) (CertInfo, bool) {
	ci, ok := ctx.Value(peerKey{}).(CertInfo)
	return ci, ok
}

// ============================================================================
// Authorization: tls.Config.VerifyConnection
// ============================================================================

// Policy decides which verified peers may connect. Go's chain verification
// only proves the cert came from your CA. Policy decides WHO is allowed.
//
// A peer is allowed if it matches ANY entry in ANY non-empty allow list.
// If every allow list is empty, any verified peer is allowed.
type Policy struct {
	AllowedCNs          []string      // exact match on Subject.CommonName
	AllowedURIs         []string      // exact match on any URI SAN, e.g. "spiffe://example.org/svc/api"
	AllowedFingerprints []string      // pin specific certs (colon hex SHA-256, as from Fingerprint)
	MinRemaining        time.Duration // reject certs that expire sooner than this (0 = off)
}

// VerifyConnection has the signature of tls.Config.VerifyConnection.
// It runs during the handshake, after chain verification, on every
// connection, including resumed ones (VerifyPeerCertificate does not run
// on resumption). Returning an error aborts the handshake and sends the
// peer an alert.
func (p Policy) VerifyConnection(cs tls.ConnectionState) error {
	leaf, err := PeerLeaf(cs)
	if err != nil {
		return err
	}
	if p.MinRemaining > 0 && time.Until(leaf.NotAfter) < p.MinRemaining {
		return fmt.Errorf("peer %q: certificate expires %s, inside the %s minimum",
			leaf.Subject.CommonName, leaf.NotAfter.UTC().Format(time.RFC3339), p.MinRemaining)
	}
	if len(p.AllowedCNs)+len(p.AllowedURIs)+len(p.AllowedFingerprints) == 0 {
		return nil
	}
	if slices.Contains(p.AllowedCNs, leaf.Subject.CommonName) {
		return nil
	}
	for _, u := range leaf.URIs {
		if slices.Contains(p.AllowedURIs, u.String()) {
			return nil
		}
	}
	if slices.Contains(p.AllowedFingerprints, Fingerprint(leaf)) {
		return nil
	}
	return fmt.Errorf("peer %q (sha256 %s) is not authorized", leaf.Subject.CommonName, Fingerprint(leaf))
}

// ============================================================================
// tls.Config.VerifyPeerCertificate
// ============================================================================

// LogPeerCertificates returns a VerifyPeerCertificate callback that logs what
// the peer presented and accepts it.
//
// When Go verifies the chain (RequireAndVerifyClientCert, or any client
// config without InsecureSkipVerify), this runs only AFTER verification
// succeeds, so rejected peers never reach it. To log rejected certs during
// debugging, use ClientAuth: RequireAnyClientCert together with VerifyChain.
func LogPeerCertificates(logf func(format string, args ...any)) func([][]byte, [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		for i, raw := range rawCerts {
			c, err := x509.ParseCertificate(raw)
			if err != nil {
				logf("peer cert %d: unparseable: %v", i, err)
				continue
			}
			logf("peer cert %d:\n%s", i, DescribeCert(c))
		}
		return nil
	}
}

// VerifyChain returns a VerifyPeerCertificate callback that does by hand what
// Go does for RequireAndVerifyClientCert: parse the presented certs, build a
// chain from the leaf through any intermediates to roots, and check the EKU.
//
// Use it with ClientAuth: RequireAnyClientCert to see each step, or to log
// why a cert failed before rejecting it. Production code should leave this
// to Go (RequireAndVerifyClientCert + ClientCAs).
func VerifyChain(roots *x509.CertPool, usage x509.ExtKeyUsage, logf func(string, ...any)) func([][]byte, [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("peer sent no certificate")
		}
		certs := make([]*x509.Certificate, 0, len(rawCerts))
		for i, raw := range rawCerts {
			c, err := x509.ParseCertificate(raw)
			if err != nil {
				return fmt.Errorf("peer cert %d: %w", i, err)
			}
			certs = append(certs, c)
		}
		inter := x509.NewCertPool()
		for _, c := range certs[1:] { // [0] is the leaf; the rest are intermediates
			inter.AddCert(c)
		}
		chains, err := certs[0].Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: inter,
			KeyUsages:     []x509.ExtKeyUsage{usage},
		})
		if err != nil {
			if logf != nil {
				logf("rejecting peer %q: %s", certs[0].Subject.CommonName, ExplainHandshakeError(err))
			}
			return err
		}
		if logf != nil {
			logf("peer %q verified via %d chain(s)", certs[0].Subject.CommonName, len(chains))
		}
		return nil
	}
}

// ============================================================================
// Handshake and errors
// ============================================================================

// Handshake asserts conn is a *tls.Conn and completes its handshake within
// timeout. Without this the handshake runs on the first Read/Write, and a
// client that never sends a ClientHello can hold the goroutine open.
func Handshake(ctx context.Context, conn net.Conn, timeout time.Duration) (*tls.Conn, error) {
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return nil, fmt.Errorf("not a TLS connection: %T", conn)
	}
	hctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		return nil, err
	}
	return tc, nil
}

// ExplainHandshakeError turns a TLS/x509 error into a likely cause.
// It works for errors seen on either side of the connection.
func ExplainHandshakeError(err error) string {
	if err == nil {
		return "ok"
	}
	var (
		rec     tls.RecordHeaderError
		unknown x509.UnknownAuthorityError
		invalid x509.CertificateInvalidError
		host    x509.HostnameError
		opErr   *net.OpError
	)
	switch {
	case errors.As(err, &rec):
		return fmt.Sprintf("peer is not speaking TLS (first bytes %x): plain TCP on one side?", rec.RecordHeader)

	case errors.As(err, &unknown):
		return "certificate not signed by a trusted CA: check ClientCAs (server) or RootCAs (client) " +
			"and that the peer sends its intermediates. " + err.Error()

	case errors.As(err, &invalid):
		switch invalid.Reason {
		case x509.Expired:
			return "certificate expired or not yet valid (check clocks). " + err.Error()
		case x509.IncompatibleUsage:
			return "certificate has the wrong ExtKeyUsage, e.g. a server cert presented as a client cert. " + err.Error()
		case x509.NotAuthorizedToSign:
			return "issuer is not a CA (IsCA/BasicConstraints or KeyUsageCertSign missing). " + err.Error()
		case x509.TooManyIntermediates:
			return "chain is longer than a CA's MaxPathLen allows. " + err.Error()
		}
		return "certificate invalid: " + err.Error()

	case errors.As(err, &host):
		return fmt.Sprintf("server certificate does not cover %q: add it to DNSNames/IPAddresses or fix ServerName. %v",
			host.Host, err)

	case errors.As(err, &opErr) && opErr.Op == "remote error":
		// The PEER rejected us and sent an alert; the real reason is in its logs.
		msg := opErr.Err.Error()
		switch {
		case strings.Contains(msg, "certificate required"):
			// Go's client only sends a cert issued by one of the CAs the server
			// lists in its CertificateRequest (taken from the server's ClientCAs).
			// If none match, it silently sends nothing.
			return "peer requires a client certificate and none was sent: tls.Config.Certificates is empty, " +
				"or none of our certs was issued by a CA the server trusts. " + msg
		case strings.Contains(msg, "unknown certificate authority"):
			return "peer does not trust the CA that signed our certificate. " + msg
		case strings.Contains(msg, "bad certificate"):
			return "peer rejected our certificate: wrong EKU, or its VerifyConnection/VerifyPeerCertificate refused it. " + msg
		case strings.Contains(msg, "expired certificate"):
			return "peer says our certificate is expired. " + msg
		case strings.Contains(msg, "protocol version"):
			return "no TLS version in common: check MinVersion/MaxVersion on both sides. " + msg
		}
		return "peer aborted the handshake: " + msg

	case strings.Contains(err.Error(), "client didn't provide a certificate"):
		return "client sent no certificate but ClientAuth requires one: the client has none configured, " +
			"or (Go clients) none of its certs was issued by a CA in our ClientCAs. " + err.Error()

	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return "handshake timed out: the peer stalled or is not speaking TLS"

	case errors.Is(err, io.EOF):
		return "peer closed the connection during the handshake (it may have rejected us without an alert)"
	}
	return err.Error()
}

// ============================================================================
// helpers
// ============================================================================

func publicKeyName(k any) string {
	switch k := k.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return fmt.Sprintf("%T", k)
}

var ekuNames = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageAny:             "any",
	x509.ExtKeyUsageServerAuth:      "serverAuth",
	x509.ExtKeyUsageClientAuth:      "clientAuth",
	x509.ExtKeyUsageCodeSigning:     "codeSigning",
	x509.ExtKeyUsageEmailProtection: "emailProtection",
	x509.ExtKeyUsageTimeStamping:    "timeStamping",
	x509.ExtKeyUsageOCSPSigning:     "OCSPSigning",
}

func ekuName(e x509.ExtKeyUsage) string {
	if n, ok := ekuNames[e]; ok {
		return n
	}
	return fmt.Sprintf("eku(%d)", e)
}

func colonHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	parts := make([]string, len(b))
	for i, v := range b {
		parts[i] = fmt.Sprintf("%02X", v)
	}
	return strings.Join(parts, ":")
}
