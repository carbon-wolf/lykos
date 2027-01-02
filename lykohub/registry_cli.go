package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

type registryFlags struct {
	path, key, op, subject, purpose, label, out, policy, target string
	ttl                                                         time.Duration
	permanent, confirm                                          bool
}

func registryOptions(f *flag.FlagSet) *registryFlags {
	o := new(registryFlags)
	f.StringVar(&o.path, "registry", "", "strict encrypted registry path (replaces -auth and -keysfile)")
	f.StringVar(&o.key, "registry-key", "", "separate registry key and generation pin path")
	f.StringVar(&o.op, "registry-op", "", "local administration only: init, show, issue, check, apply, revoke, disable")
	f.StringVar(&o.subject, "subject", "", "existing subject for another credential (default new)")
	f.StringVar(&o.purpose, "purpose", "", "issue agent or ctrl")
	f.StringVar(&o.label, "label", "", "non-secret display label")
	f.StringVar(&o.out, "credential-out", "", "new private file for one-time credential delivery")
	f.StringVar(&o.policy, "policy", "", "JSON containing revision, groups and grants")
	f.StringVar(&o.target, "target", "", "full public ID for revoke or disable")
	f.DurationVar(&o.ttl, "ttl", 0, "lifetime for new credential, e.g. 24h")
	f.BoolVar(&o.permanent, "permanent-agent", false, "explicitly issue a non-expiring node credential")
	f.BoolVar(&o.confirm, "confirm", false, "confirm local registry change")
	return o
}

func (o *registryFlags) validate(legacy bool, audit string) error {
	if o.path == "" && o.key == "" && o.op == "" {
		return nil
	}
	if legacy || o.path == "" || o.key == "" {
		return errors.New("strict registry requires both paths and excludes -auth and -keysfile")
	}
	if newHubAuditLogger(audit) == nil {
		return errors.New("strict registry requires -audit")
	}
	paths := map[string]bool{}
	for _, s := range []string{o.path, o.key, o.path + ".pending", audit, o.out, o.policy} {
		if s == "" {
			continue
		}
		name, err := filepath.Abs(s)
		if err != nil || paths[strings.ToLower(name)] {
			return errors.New("registry, audit, policy and delivery paths must be distinct")
		}
		paths[strings.ToLower(name)] = true
	}
	if o.op != "" && o.op != "show" && o.op != "check" && !o.confirm {
		return errors.New("local change requires -confirm")
	}
	return nil
}

type registryPolicy struct {
	Revision uint64              `json:"revision"`
	Groups   map[string][]string `json:"groups"`
	Grants   []grant             `json:"grants"`
}

// Decoder.DisallowUnknownFields alone accepts repeated and case-folded keys.
// A policy must have exactly one interpretation, including its scope.
func uniqueFields(dec *json.Decoder, depth int) error {
	if depth > 8 {
		return errors.New("policy nesting limit")
	}
	token, err := dec.Token()
	if err != nil {
		return err
	}
	if token == nil {
		return errors.New("null policy value")
	}
	start, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	seen := make(map[string]bool)
	for dec.More() {
		if start == '{' {
			t, err := dec.Token()
			if err != nil {
				return err
			}
			k, ok := t.(string)
			if !ok || seen[strings.ToLower(k)] {
				return errors.New("ambiguous policy field")
			}
			seen[strings.ToLower(k)] = true
		}
		if err := uniqueFields(dec, depth+1); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

func (d *registryData) applyPolicy(raw []byte) error {
	var p registryPolicy
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if !utf8.Valid(raw) || uniqueFields(json.NewDecoder(bytes.NewReader(raw)), 0) != nil || dec.Decode(&p) != nil || dec.Decode(&struct{}{}) != io.EOF {
		return errors.New("invalid or ambiguous JSON policy")
	}
	if p.Revision != d.Revision {
		return errors.New("stale policy revision")
	}
	next := *d
	next.Groups, next.Grants = p.Groups, p.Grants
	if err := next.validate(); err != nil {
		return err
	}
	*d = next
	return nil
}

func exportCredential(path string, c credential) error {
	if path == "" {
		return errors.New("issue requires -credential-out")
	}
	f, err := createRegistryPrivate(path)
	if err != nil {
		return err
	}
	out := map[string]string{"token": c.Secret}
	if c.Purpose == "agent" {
		out["id"] = c.Subject
	}
	return errors.Join(json.NewEncoder(f).Encode(out), f.Sync(), f.Close())
}

func (o *registryFlags) run(out io.Writer, audit *hubAuditLogger) (err error) {
	var r *registry
	id := ""
	defer func() {
		result := "ok"
		if err != nil {
			result = "failed"
		}
		var rev uint64
		if r != nil && r.data != nil {
			rev = r.data.Revision
		}
		audit.Log(hubAuditEntry{Event: "registry_local", Actor: "local", Agent: id, Action: o.op, Reason: "local administration", Summary: fmt.Sprintf("revision=%d result=%s nodeCleanup=unknown", rev, result)})
	}()
	if o.op == "init" {
		r, err = initRegistry(o.path, o.key)
	} else {
		r, err = openRegistry(o.path, o.key)
	}
	if err != nil {
		return err
	}
	d := r.data
	switch o.op {
	case "init":
	case "show":
		public := *d
		public.Credentials = append([]credential{}, d.Credentials...)
		for i := range public.Credentials {
			public.Credentials[i].Secret = ""
		}
		return json.NewEncoder(out).Encode(public)
	case "issue":
		if o.ttl < 0 || o.ttl != 0 && o.permanent {
			return errors.New("invalid lifetime")
		}
		var expires int64
		if o.ttl > 0 {
			expires = time.Now().Add(o.ttl).Unix()
		}
		c, e := d.issue(o.purpose, o.subject, o.label, expires, o.permanent)
		if e != nil {
			return e
		}
		if err = d.validate(); err != nil {
			return err
		}
		if err = exportCredential(o.out, c); err != nil {
			return err
		}
		id = c.ID
		if err = r.save(d); err != nil {
			return fmt.Errorf("issue not confirmed; quarantine delivery file: %w", err)
		}
		return json.NewEncoder(out).Encode(map[string]any{"revision": r.data.Revision, "id": id, "subject": c.Subject, "expires": expires})
	case "check", "apply":
		f, e := os.Open(o.policy)
		if e != nil {
			return e
		}
		b, e := io.ReadAll(io.LimitReader(f, registryLimit+1))
		f.Close()
		if e != nil || len(b) > registryLimit {
			return errors.New("cannot read bounded policy")
		}
		if err = d.applyPolicy(b); err != nil {
			return err
		}
		if o.op == "check" {
			return json.NewEncoder(out).Encode(registryPolicy{d.Revision, d.Groups, d.Grants})
		}
		if err = r.save(d); err != nil {
			return err
		}
	case "revoke", "disable":
		id = o.target
		if o.op == "revoke" {
			if c := d.find(id); c != nil && c.State != "active" {
				break
			}
		} else {
			already := false
			for _, c := range d.Credentials {
				if c.Subject == id && c.State == "disabled" {
					already = true
					break
				}
			}
			if already {
				break
			}
		}
		if err = d.retire(o.target, o.op == "disable"); err != nil {
			return err
		}
		if err = r.save(d); err != nil {
			return err
		}
	default:
		return errors.New("unknown local registry operation")
	}
	return json.NewEncoder(out).Encode(map[string]any{"revision": r.data.Revision, "persisted": true, "hubEnforcement": "not_confirmed", "nodeCleanup": "unknown"})
}
