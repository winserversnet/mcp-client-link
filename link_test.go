package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func genKey(t *testing.T) ed25519.PrivateKey {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pubOf(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

func makeGrant(t *testing.T, signer ed25519.PrivateKey, fields map[string]any) (string, string) {
	now := time.Now().Unix()
	p := map[string]any{"billing_system": "billing-winservers", "customer": "1000", "exp": now + 300,
		"grant_id": "g-1", "iat": now, "link_key_fp": "", "node_id": 7, "order_id": "2000", "scope": "shell", "v": 1}
	for k, v := range fields {
		if v == nil {
			delete(p, k)
		} else {
			p[k] = v
		}
	}
	raw, _ := json.Marshal(p) // Go sorts map keys: same bytes as the canonical form
	return b64u(raw), b64u(ed25519.Sign(signer, append([]byte(grantPrefix), raw...)))
}

var testBind = grantBinding{NodeID: 7, BillingSystem: "billing-winservers", Customer: "1000", OrderID: "2000"}

func TestGrantVerify(t *testing.T) {
	access, device := genKey(t), genKey(t)
	fp := keyFP(pubOf(device))
	v := &grantVerifier{keys: []ed25519.PublicKey{pubOf(genKey(t)), pubOf(access)}, ownFP: fp, bind: testBind, now: time.Now}
	g, s := makeGrant(t, access, map[string]any{"link_key_fp": fp})
	if p, err := v.verify(g, s); err != nil || p.GrantID != "g-1" || p.NodeID != 7 {
		t.Fatalf("valid grant: %v %+v", err, p)
	}
	now := time.Now().Unix()
	bad := []map[string]any{
		{"link_key_fp": keyFP(pubOf(genKey(t)))},                // another machine
		{"link_key_fp": fp, "scope": "admin"},                   // scope
		{"link_key_fp": fp, "v": 2},                             // version
		{"link_key_fp": fp, "iat": now, "exp": now + 301},       // too long
		{"link_key_fp": fp, "iat": now - 400, "exp": now - 100}, // expired
		{"link_key_fp": fp, "iat": now + 200, "exp": now + 300}, // not yet valid
		{"link_key_fp": fp, "grant_id": ""},
		{"link_key_fp": fp, "extra": "x"},       // unknown field
		{"link_key_fp": fp, "order_id": "1506"}, // another order with this machine's key
		{"link_key_fp": fp, "customer": "1620"}, // another customer
		{"link_key_fp": fp, "billing_system": "billing-other"},
		{"link_key_fp": fp, "node_id": 8}, // another node
	}
	for _, f := range bad {
		g, s := makeGrant(t, access, f)
		if _, err := v.verify(g, s); err == nil {
			t.Errorf("accepted %v", f)
		}
	}
	g, s = makeGrant(t, genKey(t), map[string]any{"link_key_fp": fp}) // signed by an unknown key
	if _, err := v.verify(g, s); err == nil {
		t.Error("accepted foreign signature")
	}
	g, s = makeGrant(t, access, map[string]any{"link_key_fp": fp})
	if _, err := (&grantVerifier{keys: v.keys, ownFP: fp, now: time.Now}).verify(g, s); err == nil {
		t.Error("unbound machine must refuse")
	}
	if _, err := (&grantVerifier{ownFP: fp, bind: testBind, now: time.Now}).verify(g, s); err == nil {
		t.Error("no compiled keys must refuse")
	}
}

func TestParseGrantKeys(t *testing.T) {
	k := pubOf(genKey(t))
	keys, err := parseGrantKeys("# c\n\n " + b64u(k) + " # access-1\n")
	if err != nil || len(keys) != 1 || !keys[0].Equal(k) {
		t.Fatalf("%v %v", keys, err)
	}
	if _, err := parseGrantKeys("abc\n"); err == nil {
		t.Error("short key accepted")
	}
	if keys, _ := parseGrantKeys(grantKeysFile); len(keys) != 0 {
		t.Log("grant_keys.txt has keys:", len(keys))
	}
}

// fakeRelay accepts one client-link, checks its device signature, sends execs and collects replies.
func fakeRelay(t *testing.T, execs []map[string]any, replies chan<- map[string]any, authed chan<- bool) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		ctx := r.Context()
		var hello map[string]string
		_, b, _ := c.Read(ctx)
		_ = json.Unmarshal(b, &hello)
		nonce := make([]byte, 32)
		_, _ = rand.Read(nonce)
		out, _ := json.Marshal(map[string]string{"type": "challenge", "nonce": b64u(nonce)})
		_ = c.Write(ctx, websocket.MessageText, out)
		var auth map[string]string
		_, b, _ = c.Read(ctx)
		_ = json.Unmarshal(b, &auth)
		pub, _ := unb64u(hello["device_pub"])
		sig, _ := unb64u(auth["sig"])
		ok := len(pub) == 32 && ed25519.Verify(pub, append([]byte(devicePrefix), nonce...), sig)
		authed <- ok
		if !ok {
			return
		}
		_ = c.Write(ctx, websocket.MessageText, []byte(`{"type":"ready"}`))
		for _, e := range execs {
			out, _ := json.Marshal(e)
			_ = c.Write(ctx, websocket.MessageText, out)
		}
		for range execs {
			_, b, err := c.Read(ctx)
			if err != nil {
				return
			}
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			replies <- m
		}
	}))
}

func TestLinkEndToEnd(t *testing.T) {
	access, device := genKey(t), genKey(t)
	fp := keyFP(pubOf(device))
	g, s := makeGrant(t, access, map[string]any{"link_key_fp": fp})
	fg, fs := makeGrant(t, genKey(t), map[string]any{"link_key_fp": fp})
	dir := t.TempDir()
	file := filepath.Join(dir, "a.txt")
	execs := []map[string]any{
		{"type": "exec", "id": "1", "grant": g, "sig": s, "tool": "run_powershell", "args": map[string]any{"script": "echo hi; echo err 1>&2; exit 3"}},
		{"type": "exec", "id": "2", "grant": fg, "sig": fs, "tool": "run_powershell", "args": map[string]any{"script": "touch " + file}},
		{"type": "exec", "id": "3", "grant": g, "sig": s, "tool": "write_file", "args": map[string]any{"path": file, "data_b64": base64.StdEncoding.EncodeToString([]byte("hello"))}},
		{"type": "exec", "id": "4", "grant": g, "sig": s, "tool": "nope"},
	}
	replies, authed := make(chan map[string]any, 10), make(chan bool, 1)
	srv := fakeRelay(t, execs, replies, authed)
	defer srv.Close()
	l := newLink(&Config{RelayURL: "ws" + strings.TrimPrefix(srv.URL, "http"), NodeID: 7, BillingSystem: "billing-winservers", Customer: "1000", OrderID: "2000"}, device, []ed25519.PublicKey{pubOf(access)})
	l.slots = make(chan struct{}, len(execs))
	l.runTool = func(_ policy, ctx context.Context, name string, args json.RawMessage) (any, error) {
		if name == "write_file" {
			time.Sleep(100 * time.Millisecond) // keep the order of replies stable for the test
		}
		if name == "nope" {
			time.Sleep(200 * time.Millisecond)
		}
		return runTool(ctx, name, args)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go l.run(ctx)
	if !<-authed {
		t.Fatal("relay rejected the device signature")
	}
	got := map[string]map[string]any{}
	for i := 0; i < len(execs); i++ {
		select {
		case m := <-replies:
			got[m["id"].(string)] = m
		case <-ctx.Done():
			t.Fatalf("got only %d replies: %v", i, got)
		}
	}
	if d, _ := got["1"]["data"].(map[string]any); got["1"]["type"] != "result" || d["exit_code"] != float64(3) ||
		strings.TrimSpace(d["stdout"].(string)) != "hi" || strings.TrimSpace(d["stderr"].(string)) != "err" {
		t.Errorf("exec 1: %v", got["1"])
	}
	if got["2"]["type"] != "error" || got["2"]["code"] != "bad_grant" {
		t.Errorf("exec 2 with a foreign grant: %v", got["2"])
	}
	if b, _ := os.ReadFile(file); string(b) != "hello" {
		t.Errorf("exec 3 file = %q (and exec 2 must not have created it first)", b)
	}
	if got["4"]["code"] != "unknown_tool" {
		t.Errorf("exec 4: %v", got["4"])
	}
}

func TestScriptTimeoutKillsTree(t *testing.T) {
	start := time.Now()
	r, err := runScript(context.Background(), "sleep 30 & sleep 30", 300*time.Millisecond)
	if err != nil || r["timed_out"] != true || time.Since(start) > 5*time.Second {
		t.Fatalf("%v %v %v", r, err, time.Since(start))
	}
}

func TestFileToolsRefuseRelativePaths(t *testing.T) {
	for _, tool := range []string{"read_file", "write_file", "list_dir"} {
		if _, err := runTool(context.Background(), tool, json.RawMessage(`{"path":"a.txt"}`)); err == nil {
			t.Errorf("%s accepted a relative path", tool)
		}
	}
	if _, err := runTool(context.Background(), "run_powershell", json.RawMessage(`{"script":"x","cwd":"/"}`)); err == nil {
		t.Error("unknown argument accepted")
	}
}

func TestReadFileChunks(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(p, []byte("0123456789"), 0600)
	r, err := toolReadFile(policy{}, json.RawMessage(`{"path":"`+p+`","offset":4,"length":3}`))
	m := r.(map[string]any)
	if err != nil || m["data_b64"] != base64.StdEncoding.EncodeToString([]byte("456")) || m["eof"] != false {
		t.Fatalf("%v %v", m, err)
	}
	r, _ = toolReadFile(policy{}, json.RawMessage(`{"path":"`+p+`","offset":8}`))
	if m := r.(map[string]any); m["eof"] != true || m["length"] != 2 {
		t.Fatalf("%v", m)
	}
}

func TestDeviceKeyPersists(t *testing.T) {
	dir := t.TempDir()
	k1, err := loadOrCreateKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := loadOrCreateKey(dir)
	st, _ := os.Stat(filepath.Join(dir, "device.key"))
	if !k1.Equal(k2) || st.Mode().Perm() != 0600 {
		t.Fatalf("key not persisted or mode %v", st.Mode())
	}
}
