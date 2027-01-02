package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

const registryHeader = "LYKOS-REGISTRY-1\n"
const registryLimit = 8 << 20

type registry struct {
	nextExpiry    int64
	mu            sync.Mutex
	path, keyPath string
	data          *registryData
	pin           [64]byte // independent 256-bit encryption key followed by the exact committed ciphertext digest
	files         [2]os.FileInfo
	blocked       bool
	sessions      map[*peer]bool
}

func registryFile(path string, limit int64) ([]byte, os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return nil, nil, errors.New("registry files must be private regular files")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(actual, info) {
		return nil, nil, errors.New("registry file changed")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, nil, errors.New("cannot read bounded registry file")
	}
	return b, info, nil
}

func registryCipher(pin [64]byte) cipher.AEAD {
	b, err := aes.NewCipher(pin[:32])
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCMWithRandomNonce(b)
	if err != nil {
		panic(err)
	}
	return g
}

func initRegistry(path, keyPath string) (*registry, error) {
	r := &registry{path: path, keyPath: keyPath}
	if err := r.save(&registryData{Version: registryVersion, Credentials: []credential{}, Groups: map[string][]string{}, Grants: []grant{}}); err != nil {
		return nil, err
	}
	return openRegistry(path, keyPath)
}

func openRegistry(path, keyPath string) (*registry, error) {
	r := &registry{path: path, keyPath: keyPath, sessions: map[*peer]bool{}}
	if err := r.read(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *registry) read() error {
	if _, err := os.Lstat(r.path + ".pending"); !os.IsNotExist(err) {
		return errors.New("registry transaction incomplete")
	}
	key, kinfo, err := registryFile(r.keyPath, 64)
	if err != nil || len(key) != 64 {
		return errors.New("registry key file unavailable or invalid")
	}
	raw, info, err := registryFile(r.path, registryLimit)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(raw)
	if !bytes.HasPrefix(raw, []byte(registryHeader)) || !bytes.Equal(key[32:], digest[:]) {
		return errors.New("registry version or digest mismatch")
	}
	var pin [64]byte
	copy(pin[:], key)
	plain, err := registryCipher(pin).Open(nil, nil, raw[len(registryHeader):], []byte(registryHeader))
	if err != nil {
		return errors.New("registry authentication failed")
	}
	var d registryData
	if json.Unmarshal(plain, &d) != nil || d.Revision == 0 || d.validate() != nil {
		return errors.New("invalid registry data")
	}
	if r.data != nil && (d.Revision < r.data.Revision || d.Revision == r.data.Revision && pin != r.pin || !bytes.Equal(pin[:32], r.pin[:32])) {
		return errors.New("registry rollback or key replacement")
	}
	r.pin, r.files, r.data = pin, [2]os.FileInfo{info, kinfo}, &d
	return nil
}

func syncRegistryDir(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

func writeRegistryFile(path string, data []byte) error {
	tmp, err := createRegistryPrivate(filepath.Join(filepath.Dir(path), publicID(".registry-")))
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	n, werr := tmp.Write(data)
	if werr == nil && n != len(data) {
		werr = io.ErrShortWrite
	}
	if err = errors.Join(werr, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err = keyFileRename(name, path); err != nil {
		return err
	}
	return syncRegistryDir(path)
}

// A single writer owns the marker across processes. Once replacement starts
// any failure leaves the marker in place. No automatic fallback to old grants.
// A separately stored pin prevents replay of an older registry file alone.
func (r *registry) save(d *registryData) error {
	if r.path == "" || r.keyPath == "" || filepath.Clean(r.path) == filepath.Clean(r.keyPath) {
		return errors.New("distinct registry and key paths required")
	}
	if err := d.validate(); err != nil {
		return err
	}
	next := *d
	next.Revision++
	if next.Revision == 0 {
		return errors.New("registry revision exhausted")
	}
	plain, err := json.Marshal(next)
	if err != nil {
		return err
	}
	pin := r.pin
	if d.Revision == 0 {
		rand.Read(pin[:32])
	}
	raw := registryCipher(pin).Seal([]byte(registryHeader), nil, plain, []byte(registryHeader))
	if len(raw) > registryLimit {
		return errors.New("registry too large")
	}
	digest := sha256.Sum256(raw)
	copy(pin[32:], digest[:])
	lock := r.path + ".pending"
	marker, err := os.OpenFile(lock, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("cannot reserve registry transaction: %w", err)
	}
	if err = marker.Close(); err != nil {
		return err
	}
	if d.Revision == 0 {
		for _, p := range []string{r.path, r.keyPath} {
			if _, err = os.Lstat(p); !os.IsNotExist(err) {
				_ = os.Remove(lock)
				return errors.New("registry or key already exists")
			}
		}
	} else {
		old, _, kerr := registryFile(r.keyPath, 64)
		b, _, berr := registryFile(r.path, registryLimit)
		sum := sha256.Sum256(b)
		if r.data == nil || d.Revision != r.data.Revision || kerr != nil || berr != nil || !bytes.Equal(old, r.pin[:]) || !bytes.Equal(sum[:], r.pin[32:]) {
			_ = os.Remove(lock)
			return errors.New("registry changed; reload before editing")
		}
	}
	if err = syncRegistryDir(lock); err != nil {
		return err
	}
	if err = writeRegistryFile(r.path, raw); err != nil {
		return err
	}
	if err = writeRegistryFile(r.keyPath, pin[:]); err != nil {
		return err
	}
	if err = os.Remove(lock); err != nil {
		return err
	}
	if err = syncRegistryDir(lock); err != nil {
		return err
	}
	return r.read()
}

func (r *registry) changed() bool {
	if _, err := os.Lstat(r.path + ".pending"); !os.IsNotExist(err) {
		return true
	}
	for i, path := range []string{r.path, r.keyPath} {
		fi, err := os.Lstat(path)
		if err != nil || !sameKeySnapshot(r.files[i], fi) || r.files[i].Mode() != fi.Mode() {
			return true
		}
	}
	return false
}

// The watcher also expires idle sessions. Registration checks the revision
// again after upgrade, so an in-flight authentication cannot cross a change.
func (r *registry) refresh() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.blocked {
		return
	}
	now := time.Now().Unix()
	if r.changed() {
		// A local CLI may be replacing the pair. Freeze admission while it commits.
		for i := 0; i < 20; i++ {
			if _, err := os.Lstat(r.path + ".pending"); os.IsNotExist(err) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err := r.read(); err != nil {
			log.Printf("registry unavailable, denying all access until restart: %v", err)
			r.blocked = true
		}
	} else if r.nextExpiry == 0 || now < r.nextExpiry {
		return
	}
	r.reconcileLocked(time.Now().Unix())
}
