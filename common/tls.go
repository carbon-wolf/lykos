package common

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// MinTLSVersion is the minimum TLS version accepted for hub connections.
const MinTLSVersion = tls.VersionTLS13

// ClientTLSConfig builds the TLS configuration used by lyko and lykod when
// dialing lykohub over WSS:
//   - default: verify the server certificate against the system root store
//   - caFile:  verify against the certificate(s) in the given PEM file instead
//     (private CA or a pinned hub certificate)
//   - insecure: explicitly skip verification (debugging only)
//
// caFile and insecure are conflicting options and are rejected together.
func ClientTLSConfig(caFile string, insecure bool) (*tls.Config, error) {
	caFile = strings.TrimSpace(caFile)
	if insecure && caFile != "" {
		return nil, errors.New("conflicting TLS options: ca-cert cannot be combined with insecure")
	}
	cfg := &tls.Config{MinVersion: MinTLSVersion}
	if insecure {
		cfg.InsecureSkipVerify = true //nolint:gosec // explicitly requested by the operator
		return cfg, nil
	}
	if caFile != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read ca cert: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("no valid certificate in %s", caFile)
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

// ValidateHubURL enforces encrypted control-plane URLs. Plaintext ws:// is only
// accepted when the operator explicitly opted in with --insecure.
func ValidateHubURL(raw string, allowPlaintext bool) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid hub URL %q: %w", raw, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "wss":
		return nil
	case "ws":
		if allowPlaintext {
			return nil
		}
		return fmt.Errorf("plaintext hub URL %q rejected: use wss:// (or pass --insecure explicitly)", raw)
	default:
		return fmt.Errorf("unsupported hub URL scheme in %q: use wss://", raw)
	}
}

// ServerTLSConfig returns the base TLS configuration for lykohub listeners.
func ServerTLSConfig() *tls.Config {
	return &tls.Config{MinVersion: MinTLSVersion}
}

type selfSignedBundle struct {
	cert     tls.Certificate
	certPEM  []byte // leaf followed by CA
	keyPEM   []byte
	caPEM    []byte
	leafHash string
}

// generateSelfSigned creates a private CA and a server leaf certificate signed
// by it. The returned certPEM contains the leaf followed by the CA, so it can
// be used both to serve TLS and (via --ca-cert) to trust the hub.
func generateSelfSigned(hosts []string) (selfSignedBundle, error) {
	var b selfSignedBundle
	var dnsNames []string
	var ips []net.IP
	seen := map[string]bool{}
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		if ip := net.ParseIP(h); ip != nil {
			ips = append(ips, ip)
		} else {
			dnsNames = append(dnsNames, h)
		}
	}
	if len(dnsNames) == 0 && len(ips) == 0 {
		return b, errors.New("no hostnames or IPs for self-signed certificate")
	}
	serial := func() (*big.Int, error) {
		return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	}
	now := time.Now()

	// CA
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return b, err
	}
	caSerial, err := serial()
	if err != nil {
		return b, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "lykos hub self-signed CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return b, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	// Leaf
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return b, err
	}
	leafSerial, err := serial()
	if err != nil {
		return b, err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          leafSerial,
		Subject:               pkix.Name{CommonName: "lykohub"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafKey.PublicKey, caKey)
	if err != nil {
		return b, err
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return b, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	certPEM := append(append([]byte(nil), leafPEM...), caPEM...)
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return b, err
	}
	sum := sha256.Sum256(leafDER)
	b.cert, b.certPEM, b.keyPEM, b.caPEM = tlsCert, certPEM, keyPEM, caPEM
	b.leafHash = hex.EncodeToString(sum[:])
	return b, nil
}

// GenerateSelfSignedCert creates an in-memory private CA and server leaf
// certificate for the given hostnames/IPs. The returned PEM (leaf + CA) can be
// passed to clients as --ca-cert. The private key is not persisted.
func GenerateSelfSignedCert(hosts []string) (tls.Certificate, []byte, string, error) {
	b, err := generateSelfSigned(hosts)
	if err != nil {
		return tls.Certificate{}, nil, "", err
	}
	return b.cert, b.certPEM, b.leafHash, nil
}

// LoadOrCreateSelfSigned loads a previously persisted self-signed certificate
// and key, or creates both if neither exists. This keeps the certificate stable
// across restarts so clients pinned with --ca-cert stay connected. If only one
// of the files exists an error is returned.
//
// loaded is true when the existing files were reused.
func LoadOrCreateSelfSigned(certPath, keyPath string, hosts []string) (cert tls.Certificate, certPEM []byte, fingerprint string, loaded bool, err error) {
	certPath = strings.TrimSpace(certPath)
	keyPath = strings.TrimSpace(keyPath)
	if certPath == "" || keyPath == "" {
		return tls.Certificate{}, nil, "", false, errors.New("self-signed certificate paths must not be empty")
	}
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)
	certExists := certErr == nil
	keyExists := keyErr == nil
	if certExists != keyExists {
		return tls.Certificate{}, nil, "", false, fmt.Errorf("incomplete self-signed state: certExists=%v keyExists=%v (delete both to regenerate)", certExists, keyExists)
	}
	if certExists {
		certPEM, err = os.ReadFile(certPath)
		if err != nil {
			return tls.Certificate{}, nil, "", false, err
		}
		keyPEM, err := os.ReadFile(keyPath)
		if err != nil {
			return tls.Certificate{}, nil, "", false, err
		}
		cert, err = tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return tls.Certificate{}, nil, "", false, fmt.Errorf("load self-signed certificate: %w", err)
		}
		if len(cert.Certificate) == 0 {
			return tls.Certificate{}, nil, "", false, errors.New("self-signed certificate file contains no certificate")
		}
		leaf, perr := x509.ParseCertificate(cert.Certificate[0])
		if perr != nil {
			return tls.Certificate{}, nil, "", false, fmt.Errorf("parse self-signed certificate: %w", perr)
		}
		if time.Now().After(leaf.NotAfter) {
			return tls.Certificate{}, nil, "", false, fmt.Errorf("persisted self-signed certificate %s expired at %s; delete %s and %s to regenerate",
				certPath, leaf.NotAfter.Format(time.RFC3339), certPath, keyPath)
		}
		for _, h := range hosts {
			h = strings.TrimSpace(h)
			if h == "" {
				continue
			}
			if verr := leaf.VerifyHostname(h); verr != nil {
				return tls.Certificate{}, nil, "", false, fmt.Errorf("persisted self-signed certificate %s does not cover host %q (SANs: %v %v); delete %s and %s to regenerate, or add -tls-host when creating it",
					certPath, h, leaf.DNSNames, leaf.IPAddresses, certPath, keyPath)
			}
		}
		sum := sha256.Sum256(cert.Certificate[0])
		return cert, certPEM, hex.EncodeToString(sum[:]), true, nil
	}
	b, err := generateSelfSigned(hosts)
	if err != nil {
		return tls.Certificate{}, nil, "", false, err
	}
	if err := writeExclusiveFile(keyPath, b.keyPEM); err != nil {
		return tls.Certificate{}, nil, "", false, fmt.Errorf("write self-signed key: %w", err)
	}
	if err := writeExclusiveFile(certPath, b.certPEM); err != nil {
		_ = os.Remove(keyPath)
		return tls.Certificate{}, nil, "", false, fmt.Errorf("write self-signed certificate: %w", err)
	}
	return b.cert, b.certPEM, b.leafHash, false, nil
}

func writeExclusiveFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}
