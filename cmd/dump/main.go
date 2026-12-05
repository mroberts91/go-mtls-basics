package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"time"
)

var (
	version   = "dev"
	branch    = "unknown"
	commit    = "unknown"
	buildTime = "unknown"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: certdump <file.pem>")
		os.Exit(2)
	}

	printHeader()

	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fatal(err)
	}

	n := 0
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			fatal(fmt.Errorf("cert #%d: %w", n+1, err))
		}
		if n > 0 {
			fmt.Println()
		}
		n++
		printCert(n, cert)
	}
	if n == 0 {
		fatal(fmt.Errorf("no CERTIFICATE blocks found in %s", os.Args[1]))
	}
}

func printCert(idx int, c *x509.Certificate) {
	fmt.Printf("━━━ Certificate #%d ━━━\n", idx)

	section("Identity")
	kv("Subject", c.Subject.String())
	kv("Issuer", c.Issuer.String())
	kv("Serial", colonHex(c.SerialNumber.Bytes()))
	kv("Version", fmt.Sprintf("v%d", c.Version))
	kv("Self-signed", fmt.Sprint(isSelfSigned(c)))

	section("Validity")
	kv("Not before", c.NotBefore.UTC().Format(time.RFC3339))
	kv("Not after", c.NotAfter.UTC().Format(time.RFC3339))
	kv("Status", validityStatus(c))

	section("Key & signature")
	kv("Public key", describeKey(c.PublicKey))
	kv("Signature alg", c.SignatureAlgorithm.String())

	if sans := collectSANs(c); len(sans) > 0 {
		section("Subject Alt Names")
		for _, s := range sans {
			fmt.Printf("    %s\n", s)
		}
	}

	section("Extensions")
	if c.BasicConstraintsValid {
		bc := fmt.Sprintf("CA=%v", c.IsCA)
		if c.IsCA {
			switch {
			case c.MaxPathLen > 0 || c.MaxPathLenZero:
				bc += fmt.Sprintf(", pathlen=%d", c.MaxPathLen)
			default:
				bc += ", pathlen=unlimited"
			}
		}
		kv("Basic constraints", bc)
	}
	if ku := keyUsages(c.KeyUsage); len(ku) > 0 {
		kv("Key usage", strings.Join(ku, ", "))
	}
	if eku := extKeyUsages(c); len(eku) > 0 {
		kv("Ext key usage", strings.Join(eku, ", "))
	}
	if len(c.SubjectKeyId) > 0 {
		kv("Subject key ID", colonHex(c.SubjectKeyId))
	}
	if len(c.AuthorityKeyId) > 0 {
		kv("Authority key ID", colonHex(c.AuthorityKeyId))
	}
	listKV("CRL points", c.CRLDistributionPoints)
	listKV("OCSP", c.OCSPServer)
	listKV("CA issuers", c.IssuingCertificateURL)
	for _, p := range c.Policies {
		kv("Policy", p.String())
	}
	for _, e := range c.Extensions {
		if e.Critical {
			name := e.Id.String()
			if n, ok := extNames[name]; ok {
				name = n + " (" + name + ")"
			}
			kv("Critical ext", name)
		}
	}

	section("Fingerprints")
	s256 := sha256.Sum256(c.Raw)
	s1 := sha1.Sum(c.Raw)
	kv("SHA-256", colonHex(s256[:]))
	kv("SHA-1", colonHex(s1[:]))
}

func isSelfSigned(c *x509.Certificate) bool {
	if c.Subject.String() != c.Issuer.String() {
		return false
	}
	return c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

func validityStatus(c *x509.Certificate) string {
	now := time.Now()
	switch {
	case now.Before(c.NotBefore):
		return fmt.Sprintf("NOT YET VALID (starts in %s)", human(c.NotBefore.Sub(now)))
	case now.After(c.NotAfter):
		return fmt.Sprintf("EXPIRED (%s ago)", human(now.Sub(c.NotAfter)))
	default:
		return fmt.Sprintf("valid, expires in %s (total lifetime %s)",
			human(c.NotAfter.Sub(now)), human(c.NotAfter.Sub(c.NotBefore)))
	}
}

func human(d time.Duration) string {
	days := int(d.Hours() / 24)
	if days >= 1 {
		return fmt.Sprintf("%dd", days)
	}
	return d.Round(time.Minute).String()
}

func describeKey(pk any) string {
	switch k := pk.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d-bit (e=%d)", k.N.BitLen(), k.E)
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ECDSA %s", k.Curve.Params().Name)
	case ed25519.PublicKey:
		return "Ed25519"
	default:
		return fmt.Sprintf("%T", pk)
	}
}

func collectSANs(c *x509.Certificate) []string {
	var out []string
	for _, v := range c.DNSNames {
		out = append(out, "DNS:   "+v)
	}
	for _, v := range c.IPAddresses {
		out = append(out, "IP:    "+v.String())
	}
	for _, v := range c.EmailAddresses {
		out = append(out, "Email: "+v)
	}
	for _, v := range c.URIs {
		out = append(out, "URI:   "+v.String())
	}
	return out
}

func keyUsages(ku x509.KeyUsage) []string {
	names := []struct {
		bit  x509.KeyUsage
		name string
	}{
		{x509.KeyUsageDigitalSignature, "DigitalSignature"},
		{x509.KeyUsageContentCommitment, "ContentCommitment"},
		{x509.KeyUsageKeyEncipherment, "KeyEncipherment"},
		{x509.KeyUsageDataEncipherment, "DataEncipherment"},
		{x509.KeyUsageKeyAgreement, "KeyAgreement"},
		{x509.KeyUsageCertSign, "CertSign"},
		{x509.KeyUsageCRLSign, "CRLSign"},
		{x509.KeyUsageEncipherOnly, "EncipherOnly"},
		{x509.KeyUsageDecipherOnly, "DecipherOnly"},
	}
	var out []string
	for _, n := range names {
		if ku&n.bit != 0 {
			out = append(out, n.name)
		}
	}
	return out
}

var ekuNames = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageAny:             "Any",
	x509.ExtKeyUsageServerAuth:      "ServerAuth",
	x509.ExtKeyUsageClientAuth:      "ClientAuth",
	x509.ExtKeyUsageCodeSigning:     "CodeSigning",
	x509.ExtKeyUsageEmailProtection: "EmailProtection",
	x509.ExtKeyUsageTimeStamping:    "TimeStamping",
	x509.ExtKeyUsageOCSPSigning:     "OCSPSigning",
	x509.ExtKeyUsageIPSECEndSystem:  "IPSECEndSystem",
	x509.ExtKeyUsageIPSECTunnel:     "IPSECTunnel",
	x509.ExtKeyUsageIPSECUser:       "IPSECUser",
}

var extNames = map[string]string{
	"2.5.29.14": "SubjectKeyIdentifier",
	"2.5.29.15": "KeyUsage",
	"2.5.29.17": "SubjectAltName",
	"2.5.29.19": "BasicConstraints",
	"2.5.29.30": "NameConstraints",
	"2.5.29.31": "CRLDistributionPoints",
	"2.5.29.32": "CertificatePolicies",
	"2.5.29.35": "AuthorityKeyIdentifier",
	"2.5.29.37": "ExtKeyUsage",
}

func extKeyUsages(c *x509.Certificate) []string {
	var out []string
	for _, u := range c.ExtKeyUsage {
		if n, ok := ekuNames[u]; ok {
			out = append(out, n)
		} else {
			out = append(out, fmt.Sprintf("EKU(%d)", u))
		}
	}
	for _, oid := range c.UnknownExtKeyUsage {
		out = append(out, oid.String())
	}
	return out
}

func colonHex(b []byte) string {
	h := strings.ToUpper(hex.EncodeToString(b))
	var sb strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			sb.WriteByte(':')
		}
		sb.WriteString(h[i : i+2])
	}
	return sb.String()
}

func section(name string) { fmt.Printf("\n  %s\n", name) }

func kv(k, v string) { fmt.Printf("    %-18s %s\n", k+":", v) }

func listKV(k string, vs []string) {
	for _, v := range vs {
		kv(k, v)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "certdump:", err)
	os.Exit(1)
}

func printHeader() {
	fmt.Printf(header(), branch, version, commit, buildTime)
}
func header() string {
	return `
 ██████╗  ██████╗     ████████╗██╗     ███████╗
██╔════╝ ██╔═══██╗    ╚══██╔══╝██║     ██╔════╝
██║  ███╗██║   ██║       ██║   ██║     ███████╗
██║   ██║██║   ██║       ██║   ██║     ╚════██║
╚██████╔╝╚██████╔╝       ██║   ███████╗███████║
 ╚═════╝  ╚═════╝        ╚═╝   ╚══════╝╚══════╝
------------------------------------------------------------------
Go TLS Cert Dump

Git: %s (%s)(%s)
Build Time: %s
---
`
}
