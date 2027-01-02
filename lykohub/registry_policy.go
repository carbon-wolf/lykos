package main

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	wa "github.com/carbon-wolf/lykos/common"
)

const registryVersion = 1

type registryData struct {
	Version     int                 `json:"version"`
	Revision    uint64              `json:"revision"`
	Credentials []credential        `json:"credentials"`
	Groups      map[string][]string `json:"groups"`
	Grants      []grant             `json:"grants"`
}

type credential struct {
	ID      string `json:"id"`
	Subject string `json:"subject"`
	Purpose string `json:"purpose"`
	Label   string `json:"label"`
	Created int64  `json:"created"`
	Expires int64  `json:"expires"`
	State   string `json:"state"`
	Secret  string `json:"secret,omitempty"`
}

type grant struct {
	Credential string   `json:"credential"`
	Role       string   `json:"role"`
	All        bool     `json:"all,omitempty"`
	Nodes      []string `json:"nodes,omitempty"`
	Groups     []string `json:"groups,omitempty"`
	Actions    []string `json:"actions,omitempty"`
	Expires    int64    `json:"expires,omitempty"`
}

var publicEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func publicID(prefix string) string {
	var b [16]byte
	rand.Read(b[:])
	return prefix + strings.ToLower(publicEncoding.EncodeToString(b[:]))
}
func validPublicID(id, prefix string) bool {
	if !strings.HasPrefix(id, prefix) || len(id) != len(prefix)+26 {
		return false
	}
	b, err := publicEncoding.DecodeString(strings.ToUpper(id[len(prefix):]))
	return err == nil && len(b) == 16 && id == prefix+strings.ToLower(publicEncoding.EncodeToString(b))
}

func (c credential) live(now int64) bool {
	return c.State == "active" && c.Created <= now && (c.Expires == 0 || now < c.Expires)
}

func (d *registryData) find(id string) *credential {
	for i := range d.Credentials {
		if d.Credentials[i].ID == id {
			return &d.Credentials[i]
		}
	}
	return nil
}

// An existing subject is an explicit rotation or another credential for
// that principal. Never use display labels or caller-chosen node identities.
func (d *registryData) issue(purpose, subject, label string, expires int64, permanent bool) (credential, error) {
	now := time.Now().Unix()
	if purpose != "agent" && purpose != "ctrl" || permanent && (purpose != "agent" || expires != 0) || !permanent && expires <= now {
		return credential{}, errors.New("require purpose and a future expiry, or explicit permanent agent")
	}
	if subject == "" {
		subject = publicID("s_")
	} else {
		found := false
		for _, c := range d.Credentials {
			if c.Subject != subject {
				continue
			}
			if c.Purpose != purpose || c.State == "disabled" {
				return credential{}, errors.New("subject unavailable")
			}
			found = true
		}
		if !found {
			return credential{}, errors.New("unknown subject")
		}
	}
	var secret [32]byte
	rand.Read(secret[:])
	c := credential{ID: publicID("k_"), Subject: subject, Purpose: purpose, Label: label, Created: now, Expires: expires, State: "active", Secret: hex.EncodeToString(secret[:])}
	d.Credentials = append(d.Credentials, c)
	return c, nil
}

func (d *registryData) validate() error {
	if d.Version != registryVersion || d.Groups == nil || d.Credentials == nil || d.Grants == nil {
		return errors.New("invalid registry schema")
	}
	seen := map[string]bool{}
	subjects := map[string]string{}
	disabled := map[string]bool{}
	byID := map[string]credential{}
	for _, c := range d.Credentials {
		if !validPublicID(c.ID, "k_") || !validPublicID(c.Subject, "s_") || byID[c.ID].ID != "" ||
			c.Purpose != "agent" && c.Purpose != "ctrl" || len(c.Label) > 128 || !utf8.ValidString(c.Label) || strings.ContainsAny(c.Label, "\r\n\x00") ||
			c.Created <= 0 || c.Expires == 0 && c.Purpose != "agent" || c.Expires != 0 && c.Expires <= c.Created {
			return errors.New("invalid credential")
		}
		if p, ok := subjects[c.Subject]; ok && (p != c.Purpose || disabled[c.Subject] != (c.State == "disabled")) {
			return errors.New("inconsistent subject")
		}
		subjects[c.Subject] = c.Purpose
		disabled[c.Subject] = c.State == "disabled"
		switch c.State {
		case "active":
			key, err := hex.DecodeString(c.Secret)
			if err != nil || len(key) != 32 || seen[string(key)] {
				return errors.New("invalid or duplicate credential secret")
			}
			seen[string(key)] = true
		case "disabled", "revoked":
			if c.Secret != "" {
				return errors.New("retired credential retains secret")
			}
		default:
			return errors.New("invalid credential state")
		}
		byID[c.ID] = c
	}
	for name, ids := range d.Groups {
		if name == "" || len(name) > 128 || name != strings.TrimSpace(name) {
			return errors.New("invalid group")
		}
		for _, id := range ids {
			if subjects[id] != "agent" {
				return fmt.Errorf("group %q references unknown node", name)
			}
		}
	}
	for i, g := range d.Grants {
		c := byID[g.Credential]
		if c.Purpose != "ctrl" || g.Expires < 0 || g.Expires > c.Expires || g.All && (len(g.Nodes) > 0 || len(g.Groups) > 0) {
			return fmt.Errorf("invalid grant %d", i)
		}
		switch g.Role {
		case wa.RoleObserver, wa.RoleReader, wa.RoleOperator, wa.RoleAdmin:
		default:
			return fmt.Errorf("unknown role on grant %d", i)
		}
		if g.Actions != nil && len(g.Actions) == 0 {
			return errors.New("empty action list")
		}
		for _, a := range g.Actions {
			if !roleAllows(g.Role, a) || a == wa.OwnJobs && !slices.Contains(g.Actions, "exec") {
				return fmt.Errorf("invalid action on grant %d", i)
			}
		}
		for _, node := range g.Nodes {
			if subjects[node] != "agent" {
				return fmt.Errorf("unknown node on grant %d", i)
			}
		}
		for _, name := range g.Groups {
			if _, ok := d.Groups[name]; !ok {
				return fmt.Errorf("unknown group on grant %d", i)
			}
		}
	}
	return nil
}

func roleAllows(role, op string) bool {
	switch op {
	case "ping", "sysinfo":
		return role == wa.RoleObserver || role == wa.RoleReader || role == wa.RoleOperator
	case "ls", "stat", "get":
		return role == wa.RoleReader
	case "exec", wa.OwnJobs:
		return role == wa.RoleOperator
	case "keys", "revoke":
		return role == wa.RoleAdmin
	}
	return false
}

// Compile a single credential into an immutable lease. Compiling scope and
// action together prevents mixing the privileges of disjoint grants.
type accessRule struct {
	role    string
	all     bool
	nodes   map[string]bool
	actions []string
}
type accessLease struct {
	id, subject, purpose string
	expires              int64
	rules                []accessRule
}

func (d *registryData) lease(id string, now int64) *accessLease {
	c := d.find(id)
	if c == nil || !c.live(now) {
		return nil
	}
	l := &accessLease{id: c.ID, subject: c.Subject, purpose: c.Purpose, expires: c.Expires}
	for _, g := range d.Grants {
		if g.Credential != id || g.Expires != 0 && g.Expires <= now {
			continue
		}
		rule := accessRule{role: g.Role, all: g.All, nodes: map[string]bool{}, actions: g.Actions}
		for _, node := range g.Nodes {
			rule.nodes[node] = true
		}
		for _, name := range g.Groups {
			for _, node := range d.Groups[name] {
				rule.nodes[node] = true
			}
		}
		if g.Expires != 0 && g.Expires < l.expires {
			l.expires = g.Expires
		}
		l.rules = append(l.rules, rule)
	}
	return l
}

func (l *accessLease) allows(node, op string) bool {
	if l == nil || l.purpose != "ctrl" {
		return false
	}
	for _, r := range l.rules {
		if !r.all && !r.nodes[node] {
			continue
		}
		if op == "visible" && r.role != wa.RoleAdmin {
			return true
		}
		switch op {
		case "exec_async", "jobs", "job_poll", "job_kill":
			if r.role == wa.RoleOperator && slices.Contains(r.actions, wa.OwnJobs) && slices.Contains(r.actions, "exec") {
				return true
			}
			continue
		}
		if roleAllows(r.role, op) && (r.actions == nil || slices.Contains(r.actions, op)) {
			return true
		}
	}
	return false
}

func (l *accessLease) allowsMessage(m *wa.Msg) bool {
	if m.ID == "" || m.Agent == "" || m.Recursive {
		return false
	}
	switch m.T {
	case "ping", "sysinfo", "ls", "stat", "get", "exec", "exec_async", "jobs", "job_poll", "job_kill":
		return l.allows(m.Agent, m.T)
	default:
		return false
	}
}
