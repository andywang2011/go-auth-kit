package reqsign

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-crypto/sign"
)

// Request is an HTTP-framework-agnostic signed request.
type Request struct {
	Method    string
	Path      string
	RawQuery  string // unsorted raw query string; will be normalized
	Body      []byte
	AppKey    string
	Token     string
	Sign      string
	Timestamp string // Authorization-Timestamp
	Nonce     string // Authorization-Nonce
	SignVer   string // Authorization-Sign-Ver (empty or "1" => v1; "2" => v2)
	Multipart bool   // when true, body digest uses empty body
}

// Verifier verifies request signatures.
type Verifier struct {
	cfg   Config
	kv    authkit.KV
	clock authkit.Clock
	log   authkit.Logger
}

// New constructs a Verifier.
func New(cfg Config, kv authkit.KV, clock authkit.Clock, log authkit.Logger) *Verifier {
	if cfg.WindowSeconds <= 0 {
		cfg.WindowSeconds = 300
	}
	if cfg.OnKVError == "" {
		cfg.OnKVError = authkit.KVErrorDeny
	}
	if cfg.KeyPrefix == "" {
		cfg.KeyPrefix = authkit.DefaultKeyPrefix
	}
	if clock == nil {
		clock = authkit.SystemClock{}
	}
	if log == nil {
		log = authkit.NopLogger{}
	}
	return &Verifier{cfg: cfg, kv: kv, clock: clock, log: log}
}

// Verify validates a signed request.
func (v *Verifier) Verify(ctx context.Context, req Request) error {
	if v.cfg.Disabled {
		return nil
	}
	secrets := v.cfg.Secrets[req.AppKey]
	if len(secrets) == 0 {
		return authkit.NewError(authkit.CodeRequestSignInvalid, "unknown app key")
	}
	ver := strings.TrimSpace(req.SignVer)
	if ver == "" || ver == "1" {
		if !v.cfg.AllowLegacy {
			return authkit.NewError(authkit.CodeRequestSignInvalid, "legacy sign disabled")
		}
		v.log.Warn("reqsign: legacy v1 signature used", "app_key", req.AppKey)
		return v.verifyV1(req, secrets)
	}
	if ver != "2" {
		return authkit.NewError(authkit.CodeRequestSignInvalid, "unknown sign version")
	}
	return v.verifyV2(ctx, req, secrets)
}

func (v *Verifier) verifyV1(req Request, secrets []string) error {
	body := req.Body
	if body == nil {
		body = []byte{}
	}
	for _, secret := range secrets {
		h := sha256.New()
		h.Write([]byte(req.AppKey))
		h.Write(body)
		h.Write([]byte(req.Token))
		h.Write([]byte(secret))
		want := hex.EncodeToString(h.Sum(nil))
		if hmac.Equal([]byte(want), []byte(req.Sign)) {
			return nil
		}
	}
	return authkit.NewError(authkit.CodeRequestSignInvalid, "v1 mismatch")
}

func (v *Verifier) verifyV2(ctx context.Context, req Request, secrets []string) error {
	ts, err := strconv.ParseInt(strings.TrimSpace(req.Timestamp), 10, 64)
	if err != nil {
		return authkit.NewError(authkit.CodeRequestSignInvalid, "bad timestamp")
	}
	now := v.clock.Now().Unix()
	delta := now - ts
	if delta < 0 {
		delta = -delta
	}
	if delta > int64(v.cfg.WindowSeconds) {
		return authkit.NewError(authkit.CodeRequestSignInvalid, "timestamp out of window")
	}
	nonce := strings.TrimSpace(req.Nonce)
	if n := len(nonce); n < 16 || n > 64 {
		return authkit.NewError(authkit.CodeRequestSignInvalid, "bad nonce")
	}
	canon := CanonicalV2(req)
	sig, err := hex.DecodeString(req.Sign)
	if err != nil {
		// allow comparing hex strings via hmac.Equal on hex form
		sig = []byte(req.Sign)
	}
	matched := false
	for _, secret := range secrets {
		mac := sign.HMACSHA256{Key: []byte(secret)}
		want, err := mac.Sign([]byte(canon))
		if err != nil {
			continue
		}
		wantHex := hex.EncodeToString(want)
		if hmac.Equal([]byte(wantHex), []byte(req.Sign)) || hmac.Equal(want, sig) {
			matched = true
			break
		}
	}
	if !matched {
		return authkit.NewError(authkit.CodeRequestSignInvalid, "v2 mismatch")
	}
	// The nonce is claimed only after the signature verifies, so unauthenticated
	// requests can neither write keys nor burn a nonce a genuine client will use.
	return v.consumeNonce(ctx, req.AppKey, nonce)
}

func (v *Verifier) consumeNonce(ctx context.Context, appKey, nonce string) error {
	if v.kv == nil {
		if v.cfg.OnKVError == authkit.KVErrorAllow {
			return nil
		}
		return authkit.NewError(authkit.CodeRequestSignReplay, "nonce store missing")
	}
	key := fmt.Sprintf("%sreqsign:nonce:%s:%s", v.cfg.KeyPrefix, appKey, nonce)
	ttl := time.Duration(v.cfg.WindowSeconds*2) * time.Second
	ok, err := v.kv.SetNX(ctx, key, []byte("1"), ttl)
	if err != nil {
		v.log.Warn("reqsign: nonce store error", "err", err)
		if v.cfg.OnKVError == authkit.KVErrorAllow {
			return nil
		}
		return authkit.WrapError(authkit.CodeRequestSignReplay, "nonce store error", err)
	}
	if !ok {
		return authkit.NewError(authkit.CodeRequestSignReplay, "nonce replay")
	}
	return nil
}

// CanonicalV2 builds the v2 signing string.
func CanonicalV2(req Request) string {
	body := req.Body
	if req.Multipart || body == nil {
		body = []byte{}
	}
	sum := sha256.Sum256(body)
	bodyHex := hex.EncodeToString(sum[:])
	query := normalizeQuery(req.RawQuery)
	parts := []string{
		"v2",
		strings.ToUpper(req.Method),
		req.Path,
		query,
		req.Timestamp,
		req.Nonce,
		req.AppKey,
		req.Token,
		bodyHex,
	}
	return strings.Join(parts, "\n")
}

func normalizeQuery(raw string) string {
	raw = strings.TrimPrefix(raw, "?")
	if raw == "" {
		return ""
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		// fallback: sort raw pairs by key approximately
		return raw
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	first := true
	for _, k := range keys {
		for _, v := range values[k] {
			if !first {
				b.WriteByte('&')
			}
			first = false
			b.WriteString(url.QueryEscape(k))
			b.WriteByte('=')
			b.WriteString(url.QueryEscape(v))
		}
	}
	return b.String()
}

// SignV2 returns hex HMAC-SHA256 for tests/clients.
func SignV2(secret string, req Request) string {
	mac := sign.HMACSHA256{Key: []byte(secret)}
	want, _ := mac.Sign([]byte(CanonicalV2(req)))
	return hex.EncodeToString(want)
}
