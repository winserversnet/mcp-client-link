package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// A grant is signed by access.winservers.net (format: README.md, "Grants"). Its public keys are compiled into this
// binary, so neither the relay nor our control server can add one. Several keys are allowed so the key can be rotated
// without reinstalling.
//
//go:embed grant_keys.txt
var grantKeysFile string

const (
	grantPrefix = "infra-link-grant-v1\n"
	maxGrantTTL = 300
	grantSkew   = 60
)

type grantPayload struct {
	BillingSystem string `json:"billing_system"`
	Customer      string `json:"customer"`
	Exp           int64  `json:"exp"`
	GrantID       string `json:"grant_id"`
	Iat           int64  `json:"iat"`
	LinkKeyFP     string `json:"link_key_fp"`
	NodeID        int64  `json:"node_id"`
	OrderID       string `json:"order_id"`
	Scope         string `json:"scope"`
	V             int    `json:"v"`
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func unb64u(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

func keyFP(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// parseGrantKeys reads one base64url key per line; '#' starts a comment.
func parseGrantKeys(text string) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if line == "" {
			continue
		}
		raw, err := unb64u(line)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("bad grant key %q", line)
		}
		keys = append(keys, ed25519.PublicKey(raw))
	}
	return keys, nil
}

type grantBinding struct {
	NodeID        int64
	BillingSystem string
	Customer      string
	OrderID       string
}

type grantVerifier struct {
	keys  []ed25519.PublicKey
	ownFP string       // sha256 of this machine's device key
	bind  grantBinding // from config.json: the grant must name exactly this node, order, customer and billing
	now   func() time.Time
}

func (v *grantVerifier) verify(grantB64, sigB64 string) (*grantPayload, error) {
	if len(v.keys) == 0 {
		return nil, errors.New("no grant keys compiled in")
	}
	payload, err := unb64u(grantB64)
	if err != nil || len(payload) > 4096 {
		return nil, errors.New("bad grant encoding")
	}
	sig, err := unb64u(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("bad signature encoding")
	}
	msg := append([]byte(grantPrefix), payload...)
	ok := false
	for _, k := range v.keys {
		if ed25519.Verify(k, msg, sig) {
			ok = true
			break
		}
	}
	if !ok {
		return nil, errors.New("grant signature does not verify")
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	var g grantPayload
	if err := dec.Decode(&g); err != nil {
		return nil, fmt.Errorf("grant payload: %w", err)
	}
	now := v.now().Unix()
	switch {
	case g.V != 1 || (g.Scope != "shell" && g.Scope != "read"):
		return nil, errors.New("grant version or scope")
	case g.LinkKeyFP != v.ownFP:
		return nil, errors.New("grant is for another machine")
	case v.bind.NodeID <= 0 || v.bind.BillingSystem == "" || v.bind.Customer == "" || v.bind.OrderID == "":
		return nil, errors.New("machine is not bound to an order")
	case g.NodeID != v.bind.NodeID:
		return nil, errors.New("grant is for another node")
	case g.BillingSystem != v.bind.BillingSystem || g.Customer != v.bind.Customer || g.OrderID != v.bind.OrderID:
		return nil, errors.New("grant is for another order")
	case g.Exp-g.Iat <= 0 || g.Exp-g.Iat > maxGrantTTL:
		return nil, errors.New("grant lifetime")
	case now < g.Iat-grantSkew || now >= g.Exp:
		return nil, errors.New("grant expired or not yet valid")
	case g.GrantID == "":
		return nil, errors.New("grant id")
	}
	return &g, nil
}
