package config

import (
	"strings"
	"testing"
	"time"

	"github.com/bunnyiesart/Gatte/internal/gateway"
)

// The [hold] section (design/adr/0066): the opt-in list and timers live in
// reviewed TOML, with the same no-off-switch discipline the response
// timers have.

func TestHold_DefaultsWhenAbsent(t *testing.T) {
	c := mustLoad(t, minimalConfig)
	if len(c.Hold.Tools) != 0 {
		t.Errorf("held_tools default = %v, want empty (nothing held)", c.Hold.Tools)
	}
	if got := c.Hold.HoldTimeoutOrDefault(); got != gateway.DefaultHoldTimeout {
		t.Errorf("hold timeout default = %s, want %s", got, gateway.DefaultHoldTimeout)
	}
	if got := c.Hold.MaxPendingOrDefault(); got != gateway.DefaultMaxPendingHoldsPerAnalyst {
		t.Errorf("max_pending default = %d, want %d", got, gateway.DefaultMaxPendingHoldsPerAnalyst)
	}
}

func TestHold_ConfiguredValuesAreRead(t *testing.T) {
	c := mustLoad(t, minimalConfig+"\n[hold]\nheld_tools = [\"edr.isolate_host\"]\ntimeout = \"10m\"\nmax_pending_per_analyst = 4\n")
	if len(c.Hold.Tools) != 1 || c.Hold.Tools[0] != "edr.isolate_host" {
		t.Errorf("held_tools = %v", c.Hold.Tools)
	}
	if got := c.Hold.HoldTimeoutOrDefault(); got != 10*time.Minute {
		t.Errorf("hold timeout = %s, want 10m", got)
	}
	if got := c.Hold.MaxPendingOrDefault(); got != 4 {
		t.Errorf("max_pending = %d, want 4", got)
	}
}

func TestHold_ZeroTimeoutIsRefused(t *testing.T) {
	err := loadErr(t, minimalConfig+"\n[hold]\ntimeout = \"0s\"\n")
	if !strings.Contains(err.Error(), "hold.timeout") {
		t.Errorf("error does not name hold.timeout: %v", err)
	}
}

func TestHold_BareIntegerTimeoutIsRefused(t *testing.T) {
	err := loadErr(t, minimalConfig+"\n[hold]\ntimeout = 300\n")
	if !strings.Contains(err.Error(), "hold.timeout") || !strings.Contains(err.Error(), "MinHoldTimeout") {
		t.Errorf("a 300ns timeout was not caught as the nanoseconds slip: %v", err)
	}
}

func TestHold_NonPositiveBudgetIsRefused(t *testing.T) {
	err := loadErr(t, minimalConfig+"\n[hold]\nmax_pending_per_analyst = 0\n")
	if !strings.Contains(err.Error(), "hold.max_pending_per_analyst") {
		t.Errorf("error does not name hold.max_pending_per_analyst: %v", err)
	}
}
