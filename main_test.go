package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/kardianos/service"
)

type fakeSvc struct {
	service.Service
	status             service.Status
	statusErr, stopErr error
	calls              []string
}

func (f *fakeSvc) Status() (service.Status, error) { return f.status, f.statusErr }
func (f *fakeSvc) Stop() error                     { f.calls = append(f.calls, "stop"); return f.stopErr }
func (f *fakeSvc) Uninstall() error                { f.calls = append(f.calls, "uninstall"); return nil }

func TestUninstallStopsRunningService(t *testing.T) {
	boom := errors.New("boom")
	for _, c := range []struct {
		name    string
		svc     fakeSvc
		calls   string
		wantErr bool
	}{
		{"running", fakeSvc{status: service.StatusRunning}, "stop,uninstall", false},
		{"stopped", fakeSvc{status: service.StatusStopped}, "uninstall", false},
		{"stop fails", fakeSvc{status: service.StatusRunning, stopErr: boom}, "stop", true},
		{"not installed", fakeSvc{statusErr: service.ErrNotInstalled}, "", true},
	} {
		err := uninstall(&c.svc)
		if got := strings.Join(c.svc.calls, ","); got != c.calls || (err != nil) != c.wantErr {
			t.Errorf("%s: calls %q err %v", c.name, got, err)
		}
	}
}
