package websign

import (
	"fmt"
	"strings"

	authkit "github.com/andywang2011/go-auth-kit"
)

// Config is the application-facing websign configuration.
type Config struct {
	// Enabled turns verification on. False is only allowed when Env=development.
	Enabled bool
	// WindowSeconds is the allowed |now-timestamp| skew (default 300).
	WindowSeconds int
	// AllowLegacy enables v1 SHA256(appKey+body+token+secret) compatibility.
	AllowLegacy bool
	// OnRedisError is deny|allow when nonce SetNX fails (default deny).
	OnRedisError authkit.WebSignRedisErrorMode
	// Secrets maps appKey → one or more secrets (current + previous for rotation).
	Secrets map[string][]string
	// KeyPrefix for nonce keys (default pro:web:).
	KeyPrefix string
}

// ValidateConfig enforces A2 startup rules for websign.
// Empty env is a configuration error. enabled=false is only allowed when env=development.
// Production (non-development) also forbids fail-open Redis errors and legacy v1 signing.
func ValidateConfig(env string, cfg Config) error {
	env = strings.TrimSpace(strings.ToLower(env))
	if env == "" {
		return fmt.Errorf("websign: app.env is empty")
	}
	if !cfg.Enabled && env != "development" {
		return fmt.Errorf("websign: enabled=false is only allowed when app.env=development")
	}
	if env != "development" {
		if cfg.OnRedisError == authkit.WebSignRedisAllow {
			return fmt.Errorf("websign: OnRedisError=allow is forbidden outside development (replay protection must fail closed)")
		}
		if cfg.AllowLegacy {
			return fmt.Errorf("websign: AllowLegacy is forbidden outside development")
		}
	}
	return nil
}
