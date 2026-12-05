// Package mtls suppies self-sign certificate creation and helpers for mtls operations
package mtls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/mroberts91/go-tls/internal/config"
)

type Issued struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func (i *Issued) CN() string { return i.cert.Subject.CommonName }

func newKey() (crypto.Signer, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func randomSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

// sign creates a cert from tmpl. If parent is nil, the cert is self-signed.
func sign(cfg config.CertGenConfig, tmpl *x509.Certificate, parent *Issued) (*Issued, error) {
	key, err := newKey()
	if err != nil {
		return nil, err
	}
	if tmpl.SerialNumber, err = randomSerial(); err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl.NotBefore = now.Add(-5 * time.Minute)

	parentCert, signer := tmpl, key
	if parent != nil {
		// Use the PARSED parent, so its auto-generated SubjectKeyId becomes our AuthorityKeyId.
		parentCert, signer = parent.cert, parent.key
	}

	// tmpl.Subject.Organization = []string{cfg.Organization}
	// tmpl.Subject.Country = []string{cfg.Country}
	// tmpl.Subject.Province = []string{cfg.Province}
	// tmpl.Subject.Locality = []string{cfg.Locality}
	// tmpl.Subject.StreetAddress = []string{cfg.StreetAddress}
	// tmpl.Subject.PostalCode = []string{cfg.PostalCode}

	certRaw, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, key.Public(), signer)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(certRaw)
	if err != nil {
		return nil, err
	}
	return &Issued{cert: cert, key: key}, nil
}

func NewCA(cfg config.CertGenConfig) (*Issued, error) {
	return sign(cfg, &x509.Certificate{
		Subject:               pkix.Name{CommonName: cfg.CommonName},
		NotAfter:              time.Now().AddDate(5, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true, // without this, IsCA is ignored
		MaxPathLenZero:        true, // may sign leaves only, no intermediates
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		// No ExtKeyUsage on the root: Go applies a CA's EKUs to the whole chain.
		// SubjectKeyId left empty: Go fills it in for CA certs.
	}, nil)
}

func NewServer(cfg config.CertGenConfig, ca *Issued, hosts []string) (*Issued, error) {
	tmpl := &x509.Certificate{
		Subject:     pkix.Name{CommonName: hosts[0]}, // informational; Go checks SANs only
		NotAfter:    time.Now().AddDate(1, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature, // enough for ECDSA with ECDHE
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	return sign(cfg, tmpl, ca)
}

func NewClient(cfg config.CertGenConfig, ca *Issued, id string) (*Issued, error) {
	return sign(cfg, &x509.Certificate{
		Subject:     pkix.Name{CommonName: id}, // the identity the server authorizes on
		NotAfter:    time.Now().AddDate(1, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, ca)
}

// ---------- PEM output ----------

func certPEM(i *Issued) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: i.cert.Raw})
}

func keyPEM(i *Issued) ([]byte, error) {
	enc, err := x509.MarshalPKCS8PrivateKey(i.key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: enc}), nil
}

func WritePair(dir, name string, i *Issued) error {
	k, err := keyPEM(i)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, name+".crt"), certPEM(i), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, name+".key"), k, 0o600)
}
