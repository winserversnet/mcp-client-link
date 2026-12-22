package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"log"
	"math/rand"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// Protocol with the relay (README.md, "Protocol"):
//
//	client-link -> {"type":"hello","device_pub":..,"version":..,"os":..,"hostname":..,"mode":"full"|"read","read_paths":[..]}
//	relay       -> {"type":"challenge","nonce":<base64url 32 bytes>}
//	client-link -> {"type":"auth","sig":<Ed25519 over "infra-link-device-v1\n" + nonce>}
//	relay       -> {"type":"ready"}
//	relay       -> {"type":"exec","id":..,"grant":..,"sig":..,"tool":..,"args":{..}}
//	client-link -> {"type":"result","id":..,"data":{..}} | {"type":"error","id":..,"code":..,"message":..}
//
// Every exec carries a grant signed by access.winservers.net; without a valid one nothing runs, whatever the relay says.
const (
	devicePrefix   = "infra-link-device-v1\n"
	maxConcurrent  = 2
	maxReadMessage = 8 << 20
	pingEvery      = 20 * time.Second
	version        = "2.1.0"
)

type inMsg struct {
	Type  string          `json:"type"`
	ID    string          `json:"id"`
	Nonce string          `json:"nonce"`
	Grant string          `json:"grant"`
	Sig   string          `json:"sig"`
	Tool  string          `json:"tool"`
	Args  json.RawMessage `json:"args"`
}

type link struct {
	url      string
	key      ed25519.PrivateKey
	verifier *grantVerifier
	runTool  func(ctx context.Context, name string, args json.RawMessage) (any, error)
	slots    chan struct{}
	pol      policy
}

func newLink(cfg *Config, key ed25519.PrivateKey, keys []ed25519.PublicKey) *link {
	return &link{
		url: cfg.RelayURL, key: key,
		verifier: &grantVerifier{keys: keys, ownFP: keyFP(key.Public().(ed25519.PublicKey)), bind: grantBinding{NodeID: cfg.NodeID, BillingSystem: cfg.BillingSystem, Customer: cfg.Customer, OrderID: cfg.OrderID}, now: time.Now},
		runTool:  policyFrom(cfg).run,
		slots:    make(chan struct{}, maxConcurrent),
		pol:      policyFrom(cfg),
	}
}

// run reconnects forever with 1-30 s jittered backoff.
func (l *link) run(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := l.session(ctx)
		if ctx.Err() != nil {
			return
		}
		log.Printf("relay session ended: %v", err)
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		wait := backoff + time.Duration(rand.Int63n(int64(backoff)/2+1))
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if backoff *= 2; backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

func (l *link) session(ctx context.Context) error {
	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	conn, _, err := websocket.Dial(dctx, l.url, nil)
	cancel()
	if err != nil {
		return err
	}
	defer conn.CloseNow()
	conn.SetReadLimit(maxReadMessage)
	ctx, stop := context.WithCancel(ctx)
	defer stop()

	var wmu sync.Mutex
	send := func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		wmu.Lock()
		defer wmu.Unlock()
		wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		return conn.Write(wctx, websocket.MessageText, b)
	}
	read := func(timeout time.Duration) (*inMsg, error) {
		rctx, cancel := ctx, context.CancelFunc(func() {})
		if timeout > 0 {
			rctx, cancel = context.WithTimeout(ctx, timeout)
		}
		defer cancel()
		_, b, err := conn.Read(rctx)
		if err != nil {
			return nil, err
		}
		var m inMsg
		if err := json.Unmarshal(b, &m); err != nil {
			return nil, err
		}
		return &m, nil
	}

	host, _ := os.Hostname()
	hello := map[string]any{"type": "hello", "device_pub": b64u(l.key.Public().(ed25519.PublicKey)),
		"version": version, "os": runtime.GOOS, "hostname": host, "mode": l.pol.mode()}
	if l.pol.restrictsFiles() {
		hello["read_paths"] = append([]string{}, l.pol.readPaths...) // never null: an empty list means "no files"
	}
	if err := send(hello); err != nil {
		return err
	}
	ch, err := read(15 * time.Second)
	if err != nil {
		return err
	}
	nonce, err := unb64u(ch.Nonce)
	if ch.Type != "challenge" || err != nil || len(nonce) != 32 {
		return errors.New("expected challenge")
	}
	if err := send(map[string]string{"type": "auth", "sig": b64u(ed25519.Sign(l.key, append([]byte(devicePrefix), nonce...)))}); err != nil {
		return err
	}
	if m, err := read(15 * time.Second); err != nil {
		return err
	} else if m.Type != "ready" {
		return errors.New("relay did not accept the device key")
	}
	log.Printf("connected to relay as %s", l.verifier.ownFP)

	go func() {
		t := time.NewTicker(pingEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
				err := conn.Ping(pctx)
				cancel()
				if err != nil {
					stop()
					return
				}
			}
		}
	}()

	var wg sync.WaitGroup
	defer func() { stop(); wg.Wait() }() // a lost relay cancels running commands (their process trees are killed)
	for {
		m, err := read(0)
		if err != nil {
			return err
		}
		if m.Type != "exec" || m.ID == "" || len(m.ID) > 64 {
			continue
		}
		select {
		case l.slots <- struct{}{}:
		default:
			_ = send(map[string]string{"type": "error", "id": m.ID, "code": "busy", "message": "too many commands at once"})
			continue
		}
		wg.Add(1)
		go func(m *inMsg) {
			defer wg.Done()
			defer func() { <-l.slots }()
			_ = send(l.handle(ctx, m))
		}(m)
	}
}

func (l *link) handle(ctx context.Context, m *inMsg) map[string]any {
	g, err := l.verifier.verify(m.Grant, m.Sig)
	if err != nil {
		log.Printf("exec %s refused: %v", m.ID, err)
		return map[string]any{"type": "error", "id": m.ID, "code": "bad_grant", "message": err.Error()}
	}
	if l.pol.readOnly && writeTools[m.Tool] {
		log.Printf("exec %s refused: %s on a read-only machine", m.ID, m.Tool)
		return map[string]any{"type": "error", "id": m.ID, "code": "read_only",
			"message": "this server is read-only: " + m.Tool + " is switched off in client-link config.json"}
	}
	log.Printf("exec %s tool=%s grant=%s customer=%s/%s", m.ID, m.Tool, g.GrantID, g.BillingSystem, g.Customer)
	data, err := l.runTool(ctx, m.Tool, m.Args)
	if err != nil {
		code := "failed"
		var te *toolError
		if errors.As(err, &te) {
			code = te.code
		}
		return map[string]any{"type": "error", "id": m.ID, "code": code, "message": err.Error()}
	}
	return map[string]any{"type": "result", "id": m.ID, "data": data}
}
