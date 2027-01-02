package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	wa "github.com/carbon-wolf/lykos/common"
)

func TestN2aControllerRevocation(t *testing.T) {
	lab := n2Setup(t)
	env := lab.env
	ctrl := connectCtrlRO(t, env)
	admin := connectCtrl(t, env)
	admin.send(&wa.Msg{T: "revoke", ID: "revoke", Msg: lab.ctrl.ID})
	if m := admin.nextNonAgents(time.Second); m == nil || !m.OK {
		t.Fatal("revoke failed")
	}
	mustDisconnect(t, ctrl)
}

func mustDisconnect(t *testing.T, c *wsClient) {
	t.Helper()
	until := time.After(2 * time.Second)
	for {
		select {
		case m, ok := <-c.msgs:
			if !ok {
				return
			}
			if m.T != "agents" {
				t.Fatalf("unexpected delivery after revoke: %s", m.T)
			}
		case <-until:
			t.Fatal("revoked session stayed connected")
		}
	}
}

func registryPaths(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	return filepath.Join(dir, "registry"), filepath.Join(dir, "private")
}

func assertNotStored(t *testing.T, path, secret string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil || bytes.Contains(b, []byte(secret)) {
		t.Fatal("registry missing or contains cleartext key")
	}
}

type n2Lab struct {
	env                                 *testHubEnv
	reg                                 *registry
	state                               *registryData
	admin, ctrl, agentA, agentB, hidden credential
}

func n2Setup(t *testing.T) *n2Lab {
	t.Helper()
	path, key := registryPaths(t)
	r, err := initRegistry(path, key)
	if err != nil {
		t.Fatal(err)
	}
	d := r.data
	issue := func(kind string) credential {
		c, err := d.issue(kind, "", "label", time.Now().UTC().Add(time.Hour).Unix(), false)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	lab := &n2Lab{reg: r, state: d, admin: issue("ctrl"), ctrl: issue("ctrl"), agentA: issue("agent"), agentB: issue("agent"), hidden: issue("agent")}
	d.Groups = map[string][]string{"lab": {lab.agentA.Subject}}
	d.Grants = []grant{
		{Credential: lab.admin.ID, Role: wa.RoleAdmin, All: true},
		{Credential: lab.ctrl.ID, Role: wa.RoleObserver, Groups: []string{"lab"}},
		{Credential: lab.ctrl.ID, Role: wa.RoleOperator, Nodes: []string{lab.agentB.Subject}},
	}
	if err := r.save(d); err != nil {
		t.Fatal(err)
	}
	assertNotStored(t, path, lab.ctrl.Secret)
	r, err = openRegistry(path, key)
	if err != nil {
		t.Fatal(err)
	}
	lab.reg = r
	lab.state = r.data
	lab.env = newTestHubWithConfig(t, func(h *hub) {
		h.auth = &tokenChecker{reg: r}
		h.audit = newHubAuditLogger(filepath.Join(t.TempDir(), "audit"))
		// httptest.Server.Close does not wait for upgraded WebSockets.
		// Drain their disconnect audit writes before removing the lab files.
		t.Cleanup(func() {
			h.closeAllConnections()
			if !h.waitNoConnections(5 * time.Second) {
				t.Error("registry sessions did not drain before lab teardown")
			}
		})
	})
	lab.env.ctrlKey = lab.admin.Secret
	lab.env.ctrlROKey = lab.ctrl.Secret
	return lab
}

func (l *n2Lab) node(t *testing.T, k credential) *wsClient {
	t.Helper()
	c := dialClient(t, l.env.srv.URL, "agent", k.Secret)
	c.send(&wa.Msg{T: "hello", ID: k.Subject, State: wa.GetCancelCapability, Msg: wa.RegistryWork})
	if m := c.nextType("hello_ack", time.Second); m == nil || m.ID != k.Subject {
		t.Fatal("missing bound node")
	}
	return c
}

func TestN2aScopeAndIdentity(t *testing.T) {
	lab := n2Setup(t)
	a := lab.node(t, lab.agentA)
	b := lab.node(t, lab.agentB)
	lab.node(t, lab.hidden)
	for _, id := range []string{lab.agentB.Subject, lab.agentA.Subject} {
		c := dialClient(t, lab.env.srv.URL, "agent", lab.agentA.Secret)
		c.send(&wa.Msg{T: "hello", ID: id})
		mustDisconnect(t, c)
	}
	c := dialClient(t, lab.env.srv.URL, "ctrl", lab.ctrl.Secret)
	c.send(&wa.Msg{T: "ctrl"})
	for i := range 2 {
		if i > 0 {
			c.send(&wa.Msg{T: "list"})
		}
		m := c.nextType("agents", time.Second)
		if m == nil || len(m.List) != 2 {
			t.Fatal("unfiltered agent snapshot")
		}
		for _, item := range m.List {
			if item.ID == lab.hidden.Subject {
				t.Fatal("hidden agent")
			}
		}
	}
	var denied string
	for _, item := range []struct{ agent, op string }{
		{lab.hidden.Subject, "ping"}, {"unavailable", "ping"}, {lab.agentA.Subject, "exec"}, {lab.agentB.Subject, "get"}, {lab.agentB.Subject, "shell_start"}, {lab.agentA.Subject, "clip"}, {lab.agentB.Subject, "p2p"}, {"", "keys"}, {"", "addkey"}, {"", "revoke"}, {lab.agentB.Subject, "future"},
	} {
		c.send(&wa.Msg{T: item.op, Agent: item.agent, ID: "deny"})
		m := c.nextNonAgents(time.Second)
		if m == nil || m.T != "err" || m.OK {
			t.Fatalf("not denied +%s", item.op)
		}
		if denied == "" {
			denied = m.Msg
		} else if denied != m.Msg {
			t.Error("denial exposed presence")
		}
	}
	c.send(&wa.Msg{T: "ping", Agent: lab.agentA.Subject, ID: "ping"})
	if m := a.next(time.Second); m == nil || m.T != "ping" {
		t.Fatal("observer ping")
	}
	c.send(&wa.Msg{T: "exec", Agent: lab.agentB.Subject, ID: "exec"})
	if m := b.next(time.Second); m == nil || m.T != "exec" {
		t.Fatal("scoped operator")
	}
}

func TestN2aReloadAndFailure(t *testing.T) {
	l := n2Setup(t)
	c := connectCtrlRO(t, l.env)
	r := l.reg
	next, err := openRegistry(r.path, r.keyPath)
	if err != nil {
		t.Fatal(err)
	}
	next.data.Groups["lab"] = nil
	if err = next.save(next.data); err != nil {
		t.Fatal(err)
	}
	r.refresh()
	mustDisconnect(t, c)
	c = connectCtrlRO(t, l.env)
	if err = os.WriteFile(r.path, []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	r.refresh()
	mustDisconnect(t, c)
	if _, ok := l.env.h.auth.verifyEntry(wa.MakeToken(l.ctrl.Secret), "ctrl", time.Now()); ok {
		t.Fatal("auth after corruption")
	}
}

func TestN2aRevocationRestart(t *testing.T) {
	l := n2Setup(t)
	a := l.node(t, l.agentA)
	c := connectCtrlRO(t, l.env)
	admin := connectCtrl(t, l.env)
	c.send(&wa.Msg{T: "ping", ID: "p", Agent: l.agentA.Subject})
	old := a.next(time.Second)
	if old == nil {
		t.Fatal("missing ping")
	}
	for i, id := range []string{l.agentA.ID[:6], l.agentA.ID, l.agentA.ID} {
		admin.send(&wa.Msg{T: "revoke", ID: "r", Msg: id})
		m := admin.nextNonAgents(time.Second)
		if m == nil || m.OK != (i > 0) || m.Code != map[int]int{1: 1}[i] {
			t.Fatalf("wrong revoke outcome %d: %+v", i, m)
		}
	}
	mustDisconnect(t, a)
	h := l.env.h
	h.mu.Lock()
	leftover := len(h.routes)
	h.mu.Unlock()
	if leftover != 0 {
		t.Error("revoked agent route survived")
	}
	restored, err := openRegistry(l.reg.path, l.reg.keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := (&tokenChecker{reg: restored}).verifyEntry(wa.MakeToken(l.agentA.Secret), "agent", time.Now()); ok {
		t.Error("revoked agent restored")
	}
}

func TestN2aSessionFence(t *testing.T) {
	l := n2Setup(t)
	a := l.node(t, l.agentA)
	b := l.node(t, l.agentB)
	c := connectCtrlRO(t, l.env)
	admin := connectCtrl(t, l.env)
	c.send(&wa.Msg{T: "exec", Agent: l.agentB.Subject, ID: "work"})
	work := b.next(time.Second)
	if work == nil {
		t.Fatal("no work")
	}
	b.send(&wa.Msg{T: "eout", ID: work.ID, E: "synthetic"})
	if m := c.nextNonAgents(time.Second); m == nil || m.ID != "work" || m.T != "eout" {
		t.Error("stderr missing")
	}
	c.send(&wa.Msg{T: "kill", Agent: l.agentB.Subject, ID: "wrong"})
	if m := c.nextNonAgents(time.Second); m == nil || m.T != "err" {
		t.Error("unguarded cancellation")
	}
	c.send(&wa.Msg{T: "kill", Agent: l.agentB.Subject, ID: "work"})
	if m := b.next(time.Second); m == nil || m.T != "kill" || m.ID != work.ID {
		t.Error("owner cannot cancel")
	}
	c.send(&wa.Msg{T: "visible", Agent: l.agentA.Subject, ID: "v"})
	if m := c.nextNonAgents(time.Second); m == nil || m.T != "err" {
		t.Error("internal visibility predicate exposed")
	}
	a.expectQuiet(30 * time.Millisecond)
	admin.send(&wa.Msg{T: "revoke", ID: "r", Msg: l.ctrl.ID})
	if m := admin.nextNonAgents(time.Second); m == nil || !m.OK || m.State != wa.RegistryRevoked {
		t.Error("missing explicit receipt")
	}
	if m := b.next(time.Second); m == nil || m.T != "kill" || m.ID != work.ID {
		t.Error("revocation did not request cleanup")
	}
	mustDisconnect(t, c)
}

func TestN2aStorageFence(t *testing.T) {
	l := n2Setup(t)
	r := l.reg
	old, err := os.ReadFile(r.path)
	if err != nil {
		t.Fatal(err)
	}
	stale, err := openRegistry(r.path, r.keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = r.data.retire(l.ctrl.ID, false); err != nil {
		t.Fatal(err)
	}
	if err = r.save(r.data); err != nil {
		t.Fatal(err)
	}
	if err = stale.save(stale.data); err == nil {
		t.Fatal("stale writer rolled back revocation")
	}
	if _, err = openRegistry(r.path, r.keyPath); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(r.path, old, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = openRegistry(r.path, r.keyPath); err == nil {
		t.Fatal("restored stale registry")
	}
}

func TestN2aFailedCommitBlocks(t *testing.T) {
	l := n2Setup(t)
	c := connectCtrlRO(t, l.env)
	admin := connectCtrl(t, l.env)
	old := keyFileRename
	keyFileRename = func(string, string) error { return os.ErrPermission }
	defer func() { l.reg.mu.Lock(); keyFileRename = old; l.reg.mu.Unlock() }()
	admin.send(&wa.Msg{T: "revoke", ID: "r", Msg: l.ctrl.ID})
	mustDisconnect(t, c)
	mustDisconnect(t, admin)
	if _, ok := l.env.h.auth.verifyEntry(wa.MakeToken(l.ctrl.Secret), "ctrl", time.Now()); ok {
		t.Fatal("closed credential admitted after failed persistence")
	}
	if _, err := openRegistry(l.reg.path, l.reg.keyPath); err == nil {
		t.Fatal("restart accepted interrupted commit")
	}
}

func TestN2aPermissionMatrix(t *testing.T) {
	l := n2Setup(t)
	now := time.Now().Unix()
	d := l.state
	for _, tc := range []struct {
		role    string
		allowed []string
	}{
		{wa.RoleObserver, []string{"ping", "sysinfo"}},
		{wa.RoleReader, []string{"ping", "sysinfo", "get", "ls", "stat"}},
		{wa.RoleOperator, []string{"ping", "sysinfo", "exec"}},
		{wa.RoleAdmin, nil},
	} {
		d.Grants = []grant{{Credential: l.ctrl.ID, Role: tc.role, Nodes: []string{l.agentA.Subject}, Expires: now + 60}}
		lease := d.lease(l.ctrl.ID, now)
		for _, op := range []string{"ping", "sysinfo", "get", "ls", "stat", "exec", "kill", "jobs", "job_poll", "job_data", "shell_start", "pf", "pfdata", "p2p", "vnc", "tar", "put", "clip", "keys", "revoke", "addkey", "visible", "future"} {
			m := &wa.Msg{ID: "op", Agent: l.agentA.Subject, T: op}
			want := false
			for _, ok := range tc.allowed {
				if op == ok {
					want = true
				}
			}
			if lease.allowsMessage(m) != want {
				t.Errorf("role %s op %s want %v", tc.role, op, want)
			}
			m.Agent = l.agentB.Subject
			if lease.allowsMessage(m) {
				t.Errorf("role %s leaked %s out of scope", tc.role, op)
			}
		}
		if d.lease(l.ctrl.ID, now+60).allows(l.agentA.Subject, "visible") {
			t.Error("expired grant remained visible")
		}
	}
}

func TestN2aControllerAndNodeExpiry(t *testing.T) {
	l := n2Setup(t)
	r := l.reg
	a := l.node(t, l.agentA)
	c := connectCtrlRO(t, l.env)
	r.mu.Lock()
	r.reconcileLocked(time.Now().Add(2 * time.Hour).Unix())
	r.mu.Unlock()
	mustDisconnect(t, a)
	mustDisconnect(t, c)
}

func TestN2aRaceBeforeRegistration(t *testing.T) {
	l := n2Setup(t)
	k, ok := l.env.h.auth.verifyEntry(wa.MakeToken(l.ctrl.Secret), "ctrl", time.Now())
	if !ok {
		t.Fatal("setup")
	}
	r := l.reg
	if err := r.data.retire(l.ctrl.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := r.save(r.data); err != nil {
		t.Fatal(err)
	}
	if r.attach(l.env.h, makePeer(nil), k) {
		t.Fatal("stale auth admitted after commit")
	}
}

func TestN2aPolicyInput(t *testing.T) {
	l := n2Setup(t)
	d := l.state
	group := "lab"
	for _, bad := range []grant{
		{Credential: l.agentA.ID, Role: wa.RoleObserver, All: true},
		{Credential: l.ctrl.ID, Role: "both", All: true},
		{Credential: l.ctrl.ID, Role: wa.RoleReader, Groups: []string{"absent"}},
		{Credential: l.ctrl.ID, Role: wa.RoleObserver, Nodes: []string{l.ctrl.Subject}},
		{Credential: l.ctrl.ID, Role: wa.RoleObserver, Groups: []string{group}, Actions: []string{"exec"}},
		{Credential: l.ctrl.ID, Role: wa.RoleAdmin, All: true, Groups: []string{group}},
		{Credential: l.ctrl.ID, Role: wa.RoleObserver, Expires: l.ctrl.Expires + 1},
	} {
		next := *d
		next.Grants = []grant{bad}
		if next.validate() == nil {
			t.Errorf("invalid grant accepted: %+v", bad)
		}
	}
	for _, bad := range []string{
		`{"groups":{},"grants":[],"revision":2,"REVISION":2}`,
		`{"groups":{},"grants":[],"revision":2,"all":true}`,
		`{"groups":{},"grants":[],"revision":1}`,
		`{"groups":{},"grants":null,"revision":2}`,
		`{"groups":{},"grants":[],"revision":2}{}`,
	} {
		if d.applyPolicy([]byte(bad)) == nil {
			t.Errorf("accepted malformed policy: %s", bad)
		}
	}
	for _, legacy := range []bool{false, true} {
		o := registryFlags{path: "store", key: "pin"}
		if (o.validate(legacy, "audit") == nil) == legacy || o.validate(legacy, "off") == nil {
			t.Fatal("mixed legacy or missing audit")
		}
	}
	if _, err := d.issue("ctrl", "", "", 0, true); err == nil {
		t.Fatal("permanent ctrl admitted")
	}
	if _, err := d.issue("agent", l.ctrl.Subject, "", 0, true); err == nil {
		t.Fatal("purpose confusion")
	}
	if _, err := d.issue("ctrl", l.ctrl.Subject, "", l.ctrl.Expires, false); err != nil {
		t.Fatal(err)
	}
	if err := d.retire(l.ctrl.Subject, true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.issue("ctrl", l.ctrl.Subject, "", l.ctrl.Expires, false); err == nil {
		t.Fatal("resurrected disabled subject")
	}
	for _, c := range d.Credentials {
		if c.Subject == l.ctrl.Subject && (c.Secret != "" || c.State != "disabled") {
			t.Fatal("subject disable incomplete")
		}
	}
}

func TestN2aSelectiveLiveDowngrade(t *testing.T) {
	l := n2Setup(t)
	r := l.reg
	edit := func(grants []grant) {
		local, err := openRegistry(r.path, r.keyPath)
		if err != nil {
			t.Fatal(err)
		}
		local.data.Grants = grants
		if err = local.save(local.data); err != nil {
			t.Fatal(err)
		}
		r.refresh()
	}
	edit([]grant{{Credential: l.admin.ID, Role: wa.RoleAdmin, Groups: []string{"lab"}}, {Credential: l.ctrl.ID, Role: wa.RoleReader, Groups: []string{"lab"}}})
	a := l.node(t, l.agentA)
	b := l.node(t, l.agentB)
	admin := connectCtrl(t, l.env)
	c := connectCtrlRO(t, l.env)
	admin.send(&wa.Msg{T: "keys", ID: "list"})
	keys := admin.nextNonAgents(time.Second)
	if keys == nil || !bytes.Contains([]byte(keys.D), []byte(l.agentA.ID)) || bytes.Contains([]byte(keys.D), []byte(l.agentB.ID)) || bytes.Contains([]byte(keys.D), []byte(l.ctrl.ID)) {
		t.Fatal("admin scope")
	}
	for _, k := range []credential{l.ctrl, l.agentB} {
		admin.send(&wa.Msg{T: "revoke", ID: "r", Msg: k.ID})
		if m := admin.nextNonAgents(time.Second); m == nil || m.T != "err" {
			t.Fatal("scoped admin revoked out of scope")
		}
	}
	c.send(&wa.Msg{T: "get", ID: "g", Agent: l.agentA.Subject})
	op := a.next(time.Second)
	if op == nil || op.T != "get" {
		t.Fatal("reader get")
	}
	edit([]grant{{Credential: l.admin.ID, Role: wa.RoleAdmin, Groups: []string{"lab"}}, {Credential: l.ctrl.ID, Role: wa.RoleObserver, Groups: []string{"lab"}}})
	mustDisconnect(t, c)
	if m := a.next(time.Second); m == nil || m.T != wa.GetCancel || m.ID != op.ID {
		t.Fatal("no get cleanup")
	}
	fresh := connectCtrlRO(t, l.env)
	fresh.send(&wa.Msg{T: "get", ID: "g", Agent: l.agentA.Subject})
	if m := fresh.nextNonAgents(time.Second); m == nil || m.T != "err" {
		t.Fatal("old permission survived")
	}
	a.send(&wa.Msg{T: "fend", ID: op.ID, OK: true})
	fresh.expectQuiet(40 * time.Millisecond)
	admin.send(&wa.Msg{T: "list"})
	if m := admin.next(time.Second); m == nil || len(m.List) != 0 {
		t.Fatal("admin lost session or acquired node access")
	}
	b.expectQuiet(20 * time.Millisecond)
}

func TestN2aIdleExpiryWatcher(t *testing.T) {
	l := n2Setup(t)
	r := l.reg
	l.state.Grants[1].Expires = time.Now().Add(2 * time.Second).Unix()
	if err := r.save(l.state); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	defer func() {
		close(stop)
		<-done
	}()
	go func() {
		defer close(done)
		r.watch(stop)
	}()
	c := connectCtrlRO(t, l.env)
	select {
	case _, ok := <-c.msgs:
		if ok {
			t.Fatal("unexpected message")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("expired idle session survived")
	}
}

func TestN2aFilteredBroadcastAndReceipt(t *testing.T) {
	l := n2Setup(t)
	c := connectCtrlRO(t, l.env)
	l.node(t, l.hidden)
	if m := c.nextType("agents", time.Second); m == nil || len(m.List) != 0 {
		t.Fatal("broadcast disclosure")
	}
	a := l.node(t, l.agentA)
	if m := c.nextType("agents", time.Second); m == nil || len(m.List) != 1 || m.List[0].ID != l.agentA.Subject {
		t.Fatal("allowed broadcast missing")
	}
	c.send(&wa.Msg{T: "ping", ID: "id", Agent: l.agentA.Subject})
	op := a.next(time.Second)
	if op == nil {
		t.Fatal("ping missing")
	}
	a.send(&wa.Msg{T: "fchunk", ID: op.ID})
	a.send(&wa.Msg{T: "pong", ID: op.ID})
	if m := c.nextNonAgents(time.Second); m == nil || m.T != "pong" || m.ID != "id" {
		t.Fatal("reply ownership/type confusion")
	}
}

func TestN2aGrantNarrowingAndLegacyIsolation(t *testing.T) {
	l := n2Setup(t)
	d := l.state
	d.Grants = []grant{{Credential: l.ctrl.ID, Role: wa.RoleReader, Nodes: []string{l.agentA.Subject}, Actions: []string{"stat"}},
		{Credential: l.ctrl.ID, Role: wa.RoleOperator}}
	if err := d.validate(); err != nil {
		t.Fatal(err)
	}
	lease := d.lease(l.ctrl.ID, time.Now().Unix())
	for _, op := range []string{"stat", "ls", "get", "exec", "keys", "revoke"} {
		if lease.allows(l.agentA.Subject, op) != (op == "stat") {
			t.Fatalf("wrong action: %s", op)
		}
	}
	if lease.allows(l.agentB.Subject, "visible") {
		t.Fatal("empty scope included other node")
	}
	legacy, ok := parseKeyLine(l.hidden.Secret, true)
	if !ok {
		t.Fatal("legacy fixture")
	}
	tc := tokenChecker{reg: l.reg, static: []keyEntry{legacy}}
	if tc.verify(wa.MakeToken(legacy.hexStr), "ctrl", time.Now()) || tc.verify(wa.MakeToken(l.ctrl.Secret), "agent", time.Now()) {
		t.Fatal("legacy or wrong-purpose key admitted")
	}
}

func TestN2aRegistryWriterBarrier(t *testing.T) {
	l := n2Setup(t)
	c := connectCtrlRO(t, l.env)
	admin := connectCtrl(t, l.env)
	r := l.reg
	r.mu.Lock()
	var src *peer
	for p := range r.sessions {
		if p.lease.id == l.ctrl.ID {
			src = p
			break
		}
	}
	r.mu.Unlock()
	if src == nil {
		t.Fatal("missing owner")
	}
	// Hold a write that has already passed the dequeue check. Revocation
	// must fence new writes and wait for this one before acknowledging.
	src.writeFence.RLock()
	admin.send(&wa.Msg{T: "revoke", ID: "f", Msg: l.ctrl.ID})
	select {
	case <-src.done:
	case <-time.After(2 * time.Second):
		src.writeFence.RUnlock()
		t.Fatal("source not fenced")
	}
	early := admin.nextNonAgents(100 * time.Millisecond)
	src.writeFence.RUnlock()
	if early != nil {
		t.Fatal("acknowledged while dispatch still in progress")
	}
	if m := admin.nextNonAgents(time.Second); m == nil || !m.OK {
		t.Fatal("no receipt after dispatch finished")
	}
	mustDisconnect(t, c)
}

func TestN2aLocalAdministration(t *testing.T) {
	path, key := registryPaths(t)
	dir := filepath.Dir(path)
	o := registryFlags{path: path, key: key, op: "init", confirm: true}
	logPath := filepath.Join(dir, "audit")
	audit := newHubAuditLogger(logPath)
	var out bytes.Buffer
	run := func(op string) {
		t.Helper()
		o.op = op
		out.Reset()
		if err := o.validate(false, logPath); err != nil {
			t.Fatal(err)
		}
		if err := o.run(&out, audit); err != nil {
			t.Fatalf("%s: %v", op, err)
		}
	}
	run("init")
	o.purpose = "agent"
	o.permanent = true
	o.out = filepath.Join(dir, "delivery")
	run("issue")
	r, err := openRegistry(path, key)
	if err != nil {
		t.Fatal(err)
	}
	c := r.data.Credentials[0]
	if bytes.Contains(out.Bytes(), []byte(c.Secret)) {
		t.Fatal("secret on stdout")
	}
	if err := o.run(&out, audit); err == nil {
		t.Fatal("delivery path was overwritten")
	}
	o.out = ""
	run("show")
	if bytes.Contains(out.Bytes(), []byte(c.Secret)) {
		t.Fatal("secret in show")
	}
	o.confirm = false
	o.target = c.ID
	o.op = "revoke"
	if o.validate(false, logPath) == nil {
		t.Fatal("missing local confirmation")
	}
	o.confirm = true
	run("revoke")
	receipt := out.String()
	run("revoke")
	if out.String() != receipt {
		t.Fatal("repeated local revoke changed revision")
	}
	log, err := os.ReadFile(logPath)
	if err != nil || bytes.Contains(log, []byte(c.Secret)) || !bytes.Contains(log, []byte(c.ID)) {
		t.Fatal("unsafe or incomplete admin audit")
	}
}

func TestN2aSecondReplaceFailsClosed(t *testing.T) {
	l := n2Setup(t)
	r := l.reg
	if err := r.data.retire(l.ctrl.ID, false); err != nil {
		t.Fatal(err)
	}
	old := keyFileRename
	defer func() { keyFileRename = old }()
	keyFileRename = func(src, dst string) error {
		if dst == r.keyPath {
			return os.ErrPermission
		}
		return old(src, dst)
	}
	if r.save(r.data) == nil {
		t.Fatal("reported success before key pin was durable")
	}
	if _, err := openRegistry(r.path, r.keyPath); err == nil {
		t.Fatal("restart accepted partial commit")
	}
}
