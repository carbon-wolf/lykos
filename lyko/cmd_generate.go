package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	wa "github.com/carbon-wolf/lykos/common"
)

// `lyko generate`: registers a dedicated per-node agent key on lykohub and
// writes a clean runtime config file (`lykod-<label>.json`) that can be paired
// with any official lykod binary (`lykod -config lykod-<label>.json`).
//
// Credential separation (AUDIT S1): o.tok is only ever used by dial() /
// mustDial() as the controller credential. The node's agent key is generated
// from crypto/rand for every generate run; it is never derived from --tok,
// LYKO_TOKEN or the client config file.

type genOut struct {
	OK                  bool   `json:"ok"`
	File                string `json:"file,omitempty"`
	Label               string `json:"label,omitempty"`
	ID                  string `json:"id,omitempty"`
	KeyPrefix           string `json:"keyPrefix,omitempty"`
	Registered          bool   `json:"registered,omitempty"`
	RegistrationUnknown bool   `json:"registrationUnknown,omitempty"`
	Recovery            string `json:"recovery,omitempty"`
	ElapsedMs           int64  `json:"elapsedMs,omitempty"`
	ErrorCode           string `json:"errorCode,omitempty"`
	Error               string `json:"error,omitempty"`
}

type lykodConfigOut struct {
	URLs     []string `json:"urls"`
	IPs      []string `json:"ips,omitempty"`
	User     string   `json:"user,omitempty"`
	Pass     string   `json:"pass,omitempty"`
	Token    string   `json:"token"`
	ID       string   `json:"id,omitempty"`
	STUN     string   `json:"stun,omitempty"`
	ReadOnly bool     `json:"readOnly,omitempty"`
	CACert   string   `json:"caCert,omitempty"`
}

// generateCommitConfig is the only hook that replaces the atomic config writer;
// tests inject a post-registration write failure through it.
var generateCommitConfig = writeConfigAtomic

// generateSendAddKey and generateRegisterWaitTimeout are generation-only seams:
// tests inject definite/uncertain send failures and shorten the acknowledgement
// wait without touching ctl.go.
var (
	generateSendAddKey          = sendGenerateAddKey
	generateRegisterWaitTimeout = 15 * time.Second
)

const genKeyBytes = 32

// genSendState distinguishes a definite pre-write failure from a write error
// whose delivery outcome is unknown.
type genSendState int

const (
	genSendDefinitelyNotSent genSendState = iota
	genSendUncertain
	genSendOK
)

// genSendStateFor maps the unified write delivery fact to generate's legacy
// send-state vocabulary. No write classification happens here.
func genSendStateFor(d writeDelivery) genSendState {
	switch d {
	case writeSent:
		return genSendOK
	case writeUncertain:
		return genSendUncertain
	default:
		return genSendDefinitelyNotSent
	}
}

// sendGenerateAddKey is a thin adapter over the single shared writeTracked
// path with an explicit finite write budget. The old independent
// c.mu/SetWriteDeadline/WriteMessage implementation is deleted. The legacy
// name and shape are kept because n1_cli_test.go still calls this helper
// directly (that test file is outside the B2 write scope).
// generateAddKeyWriteBudget caps the default addkey write budget at the same
// acknowledgement wait budget so the write attempt can never outlive the ack
// deadline (task-29 L2). A non-positive ack timeout yields an immediately
// expired write budget (fail-closed, no send).
func generateAddKeyWriteBudget() time.Duration {
	total := defaultWriteTimeout
	if generateRegisterWaitTimeout <= 0 {
		return 0
	}
	if generateRegisterWaitTimeout < total {
		total = generateRegisterWaitTimeout
	}
	return total
}

func sendGenerateAddKey(c *ctl, m *wa.Msg) (genSendState, error) {
	d, err := c.writeTracked(c.deadlineBudget(generateAddKeyWriteBudget()), m)
	return genSendStateFor(d), err
}

// newGenerateAgentKey returns a fresh 32-byte random key as lowercase hex.
func newGenerateAgentKey() (string, error) {
	kb := make([]byte, genKeyBytes)
	if _, err := rand.Read(kb); err != nil {
		return "", err
	}
	return hex.EncodeToString(kb), nil
}

func genKeyPrefix(key string) string {
	if len(key) > 8 {
		return key[:8]
	}
	return key
}

// sanitizeGenerateLabel restricts a local generate label to filename-safe runes.
// It mirrors the hub's label sanitizer and never permits path separators.
func sanitizeGenerateLabel(label string) string {
	var b strings.Builder
	for _, r := range label {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '_' || r == '-':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "._")
	if runes := []rune(out); len(runes) > 64 {
		out = strings.Trim(string(runes[:64]), "._")
	}
	return out
}

// generateConfigFilename builds the default local config filename exclusively
// from the client-controlled label. Hub-returned labels are never used as a path.
func generateConfigFilename(preLabel string) string {
	safe := sanitizeGenerateLabel(preLabel)
	if safe == "" {
		safe = "node"
	}
	return "lykod-" + safe + ".json"
}

// scrubGenerateSecrets removes values that must never be echoed in error text.
// Short values are skipped to avoid corrupting ordinary messages.
func scrubGenerateSecrets(msg string, secrets ...string) string {
	for _, s := range secrets {
		if len(s) < 8 {
			continue
		}
		for _, v := range []string{s, strings.ToLower(s), strings.ToUpper(s)} {
			msg = strings.ReplaceAll(msg, v, "[REDACTED]")
		}
	}
	return msg
}

// validateConfigOutput proves, before the hub is touched, that the output
// location is not a directory and that a sibling temporary file can be created.
// The probe file is removed immediately; the target itself is left untouched.
func validateConfigOutput(path string) error {
	if fi, err := os.Stat(path); err == nil {
		if fi.IsDir() {
			return fmt.Errorf("output path %q is a directory", path)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	probe, err := os.CreateTemp(dir, ".lykod-config-probe-*")
	if err != nil {
		return err
	}
	probeName := probe.Name()
	if cerr := probe.Close(); cerr != nil {
		_ = os.Remove(probeName)
		return cerr
	}
	return os.Remove(probeName)
}

// writeConfigAtomic writes raw to a same-directory 0600 temporary file, fsyncs
// it, then renames it over path. Any failure before the rename leaves an
// existing target untouched and removes the temporary file.
func writeConfigAtomic(path string, raw []byte) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	f, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	committed = true
	return nil
}

// genResidual explains a key that is registered on the hub even though the
// config could not be written. It never includes the full key and deliberately
// requires an operator to choose the revocation target: revoking by a short
// ambiguous prefix could delete unrelated credentials.
func genResidual(label, prefix string, cause error) (msg, recovery string) {
	recovery = fmt.Sprintf("manual recovery: run `lyko keys` and confirm the residual entry by label %q and key prefix %s, then revoke only that entry with `lyko revoke <label>` (or `lyko revoke <keyPrefix>`) when label/prefix uniquely identifies it; if ambiguous, use the full key or edit the hub keysfile as the hub operator. This command did not auto-revoke anything and will not retry. The full key is not printed or persisted.", label, prefix)
	msg = fmt.Sprintf("agent key registered on hub but %v; residual registration remains on hub (label=%q, keyPrefix=%s). %s", cause, label, prefix, recovery)
	return msg, recovery
}

// genUnknownRegistration is used when addkey may have reached the hub but no
// acknowledgement arrived (or the write failed after it was attempted). Unlike
// genResidual it must not claim registration succeeded, but it still gives the
// operator the requested label/prefix and manual check/revocation steps.
func genUnknownRegistration(label, prefix string, cause error) (msg, recovery string) {
	recovery = fmt.Sprintf("manual check/recovery: registration outcome is unknown; the hub may hold a new agent key entry with requested label %q and key prefix %s. Run `lyko keys` to check whether that entry exists; if it does, revoke only that entry with `lyko revoke <label>` (or `lyko revoke <keyPrefix>`) when label/prefix uniquely identifies it; if ambiguous, use the full key or edit the hub keysfile as the hub operator. This command did not auto-revoke anything and will not retry. The full key is not printed or persisted.", label, prefix)
	msg = fmt.Sprintf("agent key registration result unknown: %v; the addkey request may have reached the hub and may have left a residual registration (label=%q, keyPrefix=%s). %s", cause, label, prefix, recovery)
	return msg, recovery
}

func genFail(jsonOut bool, code int, msg string, o genOut) int {
	msg = wa.RedactSecretPatterns(msg)
	o.OK = false
	o.ErrorCode = exitCodeToErrCode(code)
	o.Error = msg
	if jsonOut {
		emit(o)
	} else {
		fmt.Fprintln(os.Stderr, "generate failed:", msg)
	}
	return code
}

func runGenerate(o *options, jsonOut bool) int {
	start := time.Now()
	res := genOut{}
	fail := func(code int, msg string) int { return genFail(jsonOut, code, msg, res) }

	if !jsonOut && !o.configSet && os.Getenv("LYKO_NO_PROMPT") == "" && os.Getenv("AGCTL_NO_PROMPT") == "" {
		cancelled, perr := genInteractive(o)
		if perr != nil {
			return fail(exitFailed, perr.Error())
		}
		if cancelled {
			fmt.Println("cancelled")
			return exitOK
		}
	}

	if len(o.urls) == 0 {
		return fail(exitUsage, "no hub URL configured (use --url, LYKO_URL, or ~/.lykos/config.json)")
	}

	agentKey, err := newGenerateAgentKey()
	if err != nil {
		return fail(exitFailed, "generate agent key: "+err.Error())
	}

	preLabel := strings.TrimSpace(o.label)
	if preLabel == "" {
		preLabel = o.agent
	}
	if preLabel == "" {
		preLabel = fmt.Sprintf("node-%d", time.Now().Unix())
	}
	res.Label = preLabel
	res.KeyPrefix = genKeyPrefix(agentKey)
	res.ID = o.agent

	// Validate the output location before dialing: an obviously unwritable
	// destination must not leave a newly registered key behind. The default
	// filename is derived only from the client-controlled label, never from the
	// hub's response, so a malicious hub cannot redirect the write.
	defaultOut := generateConfigFilename(preLabel)
	preOut := o.out
	if preOut == "" {
		preOut = defaultOut
	}
	preAbs, err := filepath.Abs(preOut)
	if err != nil {
		return fail(exitFailed, "resolve config output path: "+err.Error())
	}
	if err := validateConfigOutput(preAbs); err != nil {
		return fail(exitFailed, "check config output: "+err.Error())
	}

	caCertOut := o.caCert
	if strings.TrimSpace(caCertOut) != "" {
		abs, aerr := filepath.Abs(caCertOut)
		if aerr != nil {
			return fail(exitFailed, "resolve ca-cert path: "+aerr.Error())
		}
		caCertOut = abs
	}

	c := mustDial(o, jsonOut)
	kid := c.nextRequestID("gk")

	// A send error or a missing acknowledgement means the hub may have processed
	// addkey. Report the outcome as unknown and require manual verification.
	unknownFail := func(code int, cause error) int {
		msg, recovery := genUnknownRegistration(res.Label, res.KeyPrefix, cause)
		msg = scrubGenerateSecrets(msg, agentKey, o.tok)
		msg = wa.RedactSecretPatterns(msg)
		res.RegistrationUnknown = true
		res.Recovery = wa.RedactSecretPatterns(recovery)
		outCode := fail(code, msg)
		activeAudit.Log(clientAuditEntry{
			Source: "cli", Action: "generate", Target: res.Label,
			GateTier: tierAllow, GateRule: "key-generate", Decision: "error",
			OK: false, ExitCode: code, Error: msg, ElapsedMs: time.Since(start).Milliseconds(),
		})
		return outCode
	}

	// Independent agent key: never send the controller credential to addkey.
	sub, oerr := c.openRequest(kid, "", "addkey", "err")
	if oerr != nil {
		notSent := "register key on hub: request could not be registered (" + oerr.Error() + "); no registration was made by this attempt"
		return fail(exitFailed, scrubGenerateSecrets(notSent, agentKey, o.tok))
	}
	defer sub.release()
	ackBudget := c.deadlineBudget(generateRegisterWaitTimeout)
	addMsg := &wa.Msg{T: "addkey", ID: kid, D: agentKey, Msg: preLabel}
	sendState, serr := generateSendAddKey(c, addMsg)
	if serr == nil && sendState != genSendOK {
		serr = errors.New("addkey send failed")
	}
	switch sendState {
	case genSendDefinitelyNotSent:
		notSent := "register key on hub: addkey was not sent (" + serr.Error() + "); no registration was made by this attempt"
		return fail(exitNoAgent, scrubGenerateSecrets(notSent, agentKey, o.tok))
	case genSendUncertain:
		return unknownFail(exitNoAgent, fmt.Errorf("sending addkey: %w", serr))
	case genSendOK:
		// Acknowledgement is handled below.
	default:
		return unknownFail(exitNoAgent, fmt.Errorf("sending addkey returned unknown state %v", sendState))
	}
	km, werr := sub.next(ackBudget)
	if werr != nil {
		return unknownFail(errCode(werr), fmt.Errorf("waiting for addkey acknowledgement: %w", werr))
	}
	if km.T == "err" {
		return fail(exitFailed, scrubGenerateSecrets("register key on hub: "+km.Msg, agentKey, o.tok))
	}

	label := strings.TrimSpace(km.Msg)
	// A hub-controlled label must never smuggle the full key back into output.
	label = scrubGenerateSecrets(label, agentKey, o.tok)
	if label == "" {
		label = preLabel
	}
	res.Label = label
	res.Registered = true

	// From here on the hub holds a newly registered key. Any failure must
	// report the residual registration and leave recovery to an operator.
	residualFail := func(cause error) int {
		if res.Label == "" {
			res.Label = preLabel
		}
		if res.KeyPrefix == "" {
			res.KeyPrefix = genKeyPrefix(agentKey)
		}
		msg, recovery := genResidual(res.Label, res.KeyPrefix, cause)
		msg = scrubGenerateSecrets(msg, agentKey, o.tok)
		msg = wa.RedactSecretPatterns(msg)
		res.Recovery = wa.RedactSecretPatterns(recovery)
		code := fail(exitFailed, msg)
		activeAudit.Log(clientAuditEntry{
			Source: "cli", Action: "generate", Target: res.Label,
			GateTier: tierAllow, GateRule: "key-generate", Decision: "error",
			OK: false, ExitCode: exitFailed, ElapsedMs: time.Since(start).Milliseconds(), Error: msg,
		})
		return code
	}

	ackKey := strings.TrimSpace(km.D)
	if !strings.EqualFold(ackKey, agentKey) {
		if ackKey != "" {
			res.KeyPrefix = genKeyPrefix(ackKey)
		}
		return residualFail(errors.New("hub acknowledged a different key than the generated agent key"))
	}

	outPath := o.out
	if outPath == "" {
		outPath = defaultOut
	}
	outAbs, err := filepath.Abs(outPath)
	if err != nil {
		return residualFail(fmt.Errorf("resolve config output path: %w", err))
	}
	cfg := lykodConfigOut{
		URLs:   o.urls,
		IPs:    o.ips,
		User:   o.nodeUser,
		Pass:   o.nodePass,
		Token:  agentKey,
		ID:     o.agent,
		STUN:   o.stun,
		CACert: caCertOut,
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return residualFail(fmt.Errorf("encode config: %w", err))
	}
	raw = append(raw, '\n')
	if err := generateCommitConfig(outAbs, raw); err != nil {
		return residualFail(fmt.Errorf("writing config failed: %w", err))
	}

	res.OK = true
	res.File = outAbs
	res.ElapsedMs = time.Since(start).Milliseconds()

	activeAudit.Log(clientAuditEntry{
		Source: "cli", Action: "generate", Target: res.Label,
		GateTier: tierAllow, GateRule: "key-generate", Decision: "auto_allow",
		OK: true, ExitCode: exitOK, ElapsedMs: res.ElapsedMs,
	})

	if jsonOut {
		emit(res)
	} else {
		fmt.Printf("[ok] %s\n  label=%s (key %s...)  id=%s  %dms\n",
			res.File, res.Label, res.KeyPrefix, res.ID, res.ElapsedMs)
		fmt.Printf("  Run on target host: lykod -config %s\n", filepath.Base(res.File))
	}
	return exitOK
}
