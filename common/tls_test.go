package common

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func startTLSServer(t *testing.T, cfg *tls.Config) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	if cfg != nil {
		srv.TLS = cfg
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestClientTLSRejectsUntrustedCert(t *testing.T) {
	srv := startTLSServer(t, nil)
	cfg, err := ClientTLSConfig("", false)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), cfg)
	if err == nil {
		_ = conn.Close()
		t.Fatal("connection to untrusted self-signed server succeeded; want verification failure")
	}
}

func TestClientTLSCAFile(t *testing.T) {
	cert, pemBytes, _, err := GenerateSelfSignedCert([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	srv := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := ClientTLSConfig(caFile, false)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), cfg)
	if err != nil {
		t.Fatalf("connection with pinned CA failed: %v", err)
	}
	_ = conn.Close()
}

func TestClientTLSCAWrongCARejected(t *testing.T) {
	srv := startTLSServer(t, nil)
	_, otherPEM, _, err := GenerateSelfSignedCert([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(t.TempDir(), "other.pem")
	if err := os.WriteFile(caFile, otherPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := ClientTLSConfig(caFile, false)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), cfg)
	if err == nil {
		_ = conn.Close()
		t.Fatal("connection with unrelated CA succeeded; want verification failure")
	}
}

func TestClientTLSHostnameMismatchRejected(t *testing.T) {
	// Certificate is valid only for example.invalid, server listens on 127.0.0.1.
	cert, pemBytes, _, err := GenerateSelfSignedCert([]string{"example.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	srv := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := ClientTLSConfig(caFile, false)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), cfg)
	if err == nil {
		_ = conn.Close()
		t.Fatal("connection with mismatched hostname succeeded; want verification failure")
	}
}

func TestClientTLSInsecureExplicit(t *testing.T) {
	srv := startTLSServer(t, nil)
	cfg, err := ClientTLSConfig("", true)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), cfg)
	if err != nil {
		t.Fatalf("explicit insecure dial failed: %v", err)
	}
	_ = conn.Close()
}

func TestClientTLSRejectsTLS12(t *testing.T) {
	srv := startTLSServer(t, &tls.Config{MaxVersion: tls.VersionTLS12})
	cfg, err := ClientTLSConfig("", true)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), cfg)
	if err == nil {
		_ = conn.Close()
		t.Fatal("TLS 1.2 server accepted; want TLS 1.3 minimum")
	}
}

func TestClientTLSBadCAFile(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(bad, []byte("not a cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ClientTLSConfig(bad, false); err == nil || !strings.Contains(err.Error(), "no valid certificate") {
		t.Fatalf("expected bad CA error, got %v", err)
	}
}

func TestClientTLSCAAndInsecureConflict(t *testing.T) {
	_, err := ClientTLSConfig("some-ca.pem", true)
	if err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("expected conflict error, got %v", err)
	}
}

func TestValidateHubURL(t *testing.T) {
	if err := ValidateHubURL("wss://hub.example.com:8082/ws", false); err != nil {
		t.Fatalf("wss rejected: %v", err)
	}
	if err := ValidateHubURL("ws://hub.example.com:8082/ws", false); err == nil {
		t.Fatal("plaintext ws:// accepted without --insecure")
	}
	if err := ValidateHubURL("ws://127.0.0.1:8082/ws", true); err != nil {
		t.Fatalf("ws:// rejected even with explicit --insecure: %v", err)
	}
	for _, bad := range []string{"http://hub.example.com", "hub.example.com:8082", "://bad"} {
		if err := ValidateHubURL(bad, true); err == nil {
			t.Fatalf("invalid URL %q accepted", bad)
		}
	}
}

func TestClientTLSRejectsTLS12WithCA(t *testing.T) {
	cert, pemBytes, _, err := GenerateSelfSignedCert([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	srv := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12})
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := ClientTLSConfig(caFile, false)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), cfg)
	if err == nil {
		_ = conn.Close()
		t.Fatal("TLS 1.2 server accepted with verified config; want TLS 1.3 minimum")
	}
}

func TestServerTLSConfigMinVersion(t *testing.T) {
	cfg := ServerTLSConfig()
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("ServerTLSConfig MinVersion = %x, want TLS 1.3", cfg.MinVersion)
	}
}

func TestSelfSignedProfileAndPersist(t *testing.T) {
	b, err := generateSelfSigned([]string{"127.0.0.1", "hub.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	rest := b.certPEM
	var certs []*x509.Certificate
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		c, perr := x509.ParseCertificate(blk.Bytes)
		if perr != nil {
			t.Fatal(perr)
		}
		certs = append(certs, c)
	}
	if len(certs) != 2 {
		t.Fatalf("expected leaf + CA in cert PEM, got %d certs", len(certs))
	}
	leaf, ca := certs[0], certs[1]
	if leaf.IsCA {
		t.Fatal("leaf certificate must not be a CA")
	}
	if !ca.IsCA {
		t.Fatal("CA certificate must have IsCA")
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "hub.example.test" {
		t.Fatalf("unexpected leaf DNS SANs: %v", leaf.DNSNames)
	}
	if len(leaf.IPAddresses) != 1 || leaf.IPAddresses[0].String() != "127.0.0.1" {
		t.Fatalf("unexpected leaf IP SANs: %v", leaf.IPAddresses)
	}
	if d := leaf.NotAfter.Sub(time.Now()); d > 366*24*time.Hour {
		t.Fatalf("leaf validity too long: %v", d)
	}
	if err := leaf.CheckSignatureFrom(ca); err != nil {
		t.Fatalf("leaf not signed by CA: %v", err)
	}

	// 持久化：首次生成，第二次复用同一证书，缺失成对文件时报错。
	dir := t.TempDir()
	certPath := filepath.Join(dir, "hub.pem")
	keyPath := certPath + ".key"
	c1, _, fp1, loaded, err := LoadOrCreateSelfSigned(certPath, keyPath, []string{"127.0.0.1"})
	if err != nil || loaded {
		t.Fatalf("first LoadOrCreate: loaded=%v err=%v", loaded, err)
	}
	c2, _, fp2, loaded, err := LoadOrCreateSelfSigned(certPath, keyPath, []string{"127.0.0.1"})
	if err != nil || !loaded {
		t.Fatalf("second LoadOrCreate: loaded=%v err=%v", loaded, err)
	}
	if fp1 != fp2 || !bytes.Equal(c1.Certificate[0], c2.Certificate[0]) {
		t.Fatal("persisted certificate changed across restarts")
	}
	if fi, err := os.Stat(keyPath); err != nil {
		t.Fatalf("key file missing: %v", err)
	} else if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %v, want 0600", fi.Mode().Perm())
	}
	_ = os.Remove(keyPath)
	if _, _, _, _, err := LoadOrCreateSelfSigned(certPath, keyPath, []string{"127.0.0.1"}); err == nil {
		t.Fatal("partial self-signed state accepted")
	}

	// 持久化证书配合 StartTLS 可被客户端用同一 PEM 校验通过。
	srv := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{c1}})
	cfg, err := ClientTLSConfig(certPath, false)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), cfg)
	if err != nil {
		t.Fatalf("dial with persisted CA failed: %v", err)
	}
	_ = conn.Close()
}

func TestSelfSignedLoadRejectsSANMismatch(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "hub.pem")
	keyPath := certPath + ".key"
	if _, _, _, _, err := LoadOrCreateSelfSigned(certPath, keyPath, []string{"127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := LoadOrCreateSelfSigned(certPath, keyPath, []string{"127.0.0.1", "new-host.example"}); err == nil {
		t.Fatal("persisted certificate loaded without covering requested host")
	}
}
