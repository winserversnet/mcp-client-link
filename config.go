package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
)

// Config binds this machine to one order. The installer writes all fields; a grant must name the same node, order,
// customer and billing, so a grant issued for another order cannot run here even if it carries this machine's key.
type Config struct {
	RelayURL      string `json:"relay_url"` // wss://mcp.winservers.net/link
	NodeID        int64  `json:"node_id"`
	BillingSystem string `json:"billing_system"`
	Customer      string `json:"customer"`
	OrderID       string `json:"order_id"`
	// ReadOnly refuses run_powershell and write_file on this machine. Only an administrator of the machine can change it.
	ReadOnly bool `json:"read_only,omitempty"`
	// ReadPaths are the folders read_file and list_dir may open in read-only mode (or whenever set). Absolute paths.
	ReadPaths []string `json:"read_paths,omitempty"`
}

func exeDir() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Dir(exe), nil
}

func loadConfig(dir string) (*Config, error) {
	data, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}), &c); err != nil {
		return nil, fmt.Errorf("config.json: %w", err)
	}
	u, err := url.Parse(c.RelayURL)
	if err != nil || u.Scheme != "wss" || u.Host == "" {
		return nil, errors.New("config.json: relay_url must be wss://host/path")
	}
	if c.NodeID <= 0 || c.BillingSystem == "" || c.Customer == "" || c.OrderID == "" {
		return nil, errors.New("config.json: node_id, billing_system, customer and order_id are required")
	}
	for _, p := range c.ReadPaths {
		if !filepath.IsAbs(p) {
			return nil, fmt.Errorf("config.json: read_paths must be absolute folders, got %q", p)
		}
	}
	return &c, nil
}

// loadOrCreateKey keeps the device key next to the binary. Only SYSTEM and Administrators can read it; the customer is
// an administrator of this machine anyway, the key only proves "this machine" to the relay.
func loadOrCreateKey(dir string) (ed25519.PrivateKey, error) {
	path := filepath.Join(dir, "device.key")
	seed, err := os.ReadFile(path)
	if err == nil {
		if len(seed) != ed25519.SeedSize {
			return nil, errors.New("device.key: bad size")
		}
		return ed25519.NewKeyFromSeed(seed), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	seed = make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(seed); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := restrictKeyFile(path); err != nil {
		return nil, fmt.Errorf("device.key permissions: %w", err)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}
