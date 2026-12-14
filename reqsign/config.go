package reqsign

import (
	"fmt"
	"log/slog"
	"sort"
	"strings"

	authkit "github.com/andywang2011/go-auth-kit"
)

// Config is the application-facing request-signature configuration.
type Config struct {
	// Disabled turns verification off; ValidateConfig allows it only when
	// env=development. The zero Config verifies: forgetting a field must never
	// mean "accept every request".
	Disabled bool
	// WindowSeconds is the allowed |now-timestamp| skew (default 300).
	WindowSeconds int
	// AllowLegacy enables v1 SHA256(appKey+body+token+secret) compatibility.
	AllowLegacy bool
	// OnKVError is deny|allow when nonce SetNX fails (default deny).
	OnKVError authkit.KVErrorMode
	// Secrets maps appKey → one or more secrets (current + previous for rotation).
	Secrets map[string][]string
	// KeyPrefix for nonce keys (default authkit.DefaultKeyPrefix).
	KeyPrefix string
}

// ValidateConfig enforces A2 startup rules for reqsign.
// Empty env is a configuration error. Disabled is only allowed when env=development.
// Production (non-development) also forbids fail-open nonce-store errors and legacy v1 signing.
func ValidateConfig(env string, cfg Config) error {
	env = strings.TrimSpace(strings.ToLower(env))
	if env == "" {
		return fmt.Errorf("reqsign: app.env is empty")
	}
	if cfg.Disabled && env != "development" {
		return fmt.Errorf("reqsign: Disabled is only allowed when app.env=development")
	}
	if env != "development" {
		if cfg.OnKVError == authkit.KVErrorAllow {
			return fmt.Errorf("reqsign: OnKVError=allow is forbidden outside development (replay protection must fail closed)")
		}
		if cfg.AllowLegacy {
			return fmt.Errorf("reqsign: AllowLegacy is forbidden outside development")
		}
	}
	return nil
}

// String lists app keys but never the secrets, so a Config in a log line or an
// error cannot leak them; GoString and LogValue follow it.
func (c Config) String() string {
	keys := make([]string, 0, len(c.Secrets))
	for k := range c.Secrets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return fmt.Sprintf("reqsign.Config{Disabled:%t WindowSeconds:%d AllowLegacy:%t OnKVError:%q AppKeys:%q KeyPrefix:%q}",
		c.Disabled, c.WindowSeconds, c.AllowLegacy, c.OnKVError, keys, c.KeyPrefix)
}

// GoString implements fmt.GoStringer.
func (c Config) GoString() string { return c.String() }

// LogValue implements slog.LogValuer.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }
