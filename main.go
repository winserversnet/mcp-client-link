package main

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/kardianos/service"
)

const (
	svcName        = "ClientLink"
	svcDisplayName = "Client Link"
	svcDesc        = "Connects this server to the customer's own AI assistant (Claude, ChatGPT) over MCP; runs commands only with a signed grant"
)

type program struct {
	link   *link
	cancel context.CancelFunc
}

func (p *program) Start(_ service.Service) error {
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	go p.link.run(ctx)
	return nil
}

func (p *program) Stop(_ service.Service) error {
	if p.cancel != nil {
		p.cancel()
	}
	return nil
}

// uninstall stops the service first: Windows only marks a running service for deletion,
// so it would stay connected until a stop or a reboot.
func uninstall(s service.Service) error {
	st, err := s.Status()
	if err != nil {
		return err
	}
	if st == service.StatusRunning {
		if err := s.Stop(); err != nil {
			return fmt.Errorf("stop before uninstall: %w", err)
		}
	}
	return s.Uninstall()
}

func main() {
	dir, err := exeDir()
	if err != nil {
		log.Fatal(err)
	}
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	key, err := loadOrCreateKey(dir)
	if err != nil {
		log.Fatalf("device key: %v", err)
	}
	if cmd == "pubkey" { // the owner binds this key to the node: infra_mcp.cli link-key-add --node H --pubkey <this>
		pub := key.Public().(ed25519.PublicKey)
		fmt.Printf("pubkey=%s\nfp=%s\n", b64u(pub), keyFP(pub))
		return
	}
	if cmd == "version" {
		fmt.Println(version)
		return
	}
	keys, err := parseGrantKeys(grantKeysFile)
	if err != nil {
		log.Fatal(err)
	}
	if len(keys) == 0 {
		log.Print("warning: no grant keys compiled in, every command will be refused")
	}
	if f, err := os.OpenFile(filepath.Join(dir, "client-link.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644); err == nil {
		log.SetOutput(f)
	}
	var prg program
	s, err := service.New(&prg, &service.Config{Name: svcName, DisplayName: svcDisplayName, Description: svcDesc})
	if err != nil {
		log.Fatal(err)
	}
	switch cmd {
	case "install", "uninstall", "start", "stop", "restart":
		var err error
		if cmd == "uninstall" {
			err = uninstall(s)
		} else {
			err = service.Control(s, cmd)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("ok")
		return
	case "", "run":
	default:
		fmt.Fprintln(os.Stderr, "usage: client-link.exe [install|uninstall|start|stop|restart|run|pubkey|version]")
		os.Exit(2)
	}
	cfg, err := loadConfig(dir)
	if err != nil {
		log.Fatal(err)
	}
	prg.link = newLink(cfg, key, keys)
	if cmd == "run" {
		log.SetOutput(os.Stderr)
		prg.link.run(context.Background())
		return
	}
	if err := s.Run(); err != nil {
		log.Fatal(err)
	}
}
