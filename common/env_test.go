package common

import "testing"

func TestEnvelopeRoundTripAndReplay(t *testing.T) {
	cPriv, cPub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sPriv, sPub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cli, err := NewSession(cPriv, sPub, cPub, false)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewSession(sPriv, sPub, cPub, true)
	if err != nil {
		t.Fatal(err)
	}

	// 双向互发
	for i := 0; i < 5; i++ {
		msg := []byte{byte(i), 'h', 'i'}
		enc := cli.Seal(msg)
		got, err := srv.Open(enc)
		if err != nil || string(got) != string(msg) {
			t.Fatalf("c2s failed: %v %q", err, got)
		}
		enc2 := srv.Seal(msg)
		got2, err := cli.Open(enc2)
		if err != nil || string(got2) != string(msg) {
			t.Fatalf("s2c failed: %v %q", err, got2)
		}
	}

	// 重放同一帧必须被拒
	f1 := cli.Seal([]byte("replay-test"))
	if _, err := srv.Open(f1); err != nil {
		t.Fatalf("first open: %v", err)
	}
	if _, err := srv.Open(f1); err == nil {
		t.Fatalf("replay was not rejected")
	}

	// 篡改密文必须被拒
	f2 := cli.Seal([]byte("tamper-test"))
	f2[len(f2)-1] ^= 0x01
	if _, err := srv.Open(f2); err == nil {
		t.Fatalf("tampered frame accepted")
	}
}
