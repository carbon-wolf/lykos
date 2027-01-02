//go:build windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Check the actual frames, including a non-zero resume offset. A smaller
// burst must not reset the rate clock, duplicate data, or change the digest.
func TestFieldR4PacedGet(t *testing.T) {
	src := bytes.Repeat([]byte("abcdefgh"), 8192)
	path := filepath.Join(t.TempDir(), "source")
	if err := os.WriteFile(path, src, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ rate, maxChunk int }{{90000, 9000}, {900000, 48 << 10}, {0, 48 << 10}} {
		t.Run(fmt.Sprint(tc.rate), func(t *testing.T) {
			a := n1Agent()
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			const off = 13
			start := time.Now()
			a.serveGet("read", path, off, tc.rate, f)
			if tc.rate > 0 && time.Since(start) < time.Second*(time.Duration(len(src))-off)/time.Duration(tc.rate) {
				t.Error("rate was not enforced")
			}
			if m := n1NextReply(t, a); m.T != "fbegin" || m.Offset != off {
				t.Fatal("missing resume header")
			}
			pos := off
			for pos < len(src) {
				m := n1NextReply(t, a)
				if m.T != "fchunk" || m.Offset != int64(pos) || m.Size <= 0 || m.Size > int64(tc.maxChunk) {
					t.Fatalf("invalid chunk at %d: kind=%s size=%d limit=%d", pos, m.T, m.Size, tc.maxChunk)
				}
				if pos == off && tc.rate != 90000 && m.Size != 48<<10 {
					t.Error("unexpected burst change at high/unlimited rate")
				}
				raw, err := base64.StdEncoding.DecodeString(m.D)
				if err != nil || len(raw) != int(m.Size) || pos+len(raw) > len(src) || !bytes.Equal(raw, src[pos:pos+len(raw)]) {
					t.Fatal("content mismatch")
				}
				pos += len(raw)
			}
			if m := n1NextReply(t, a); m.T != "fend" || !m.OK || m.SHA256 != fmt.Sprintf("%x", sha256.Sum256(src)) {
				t.Fatal("missing full-file receipt")
			}
		})
	}
}
