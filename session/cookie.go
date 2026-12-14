package session

import "net/http"

// CookieAttrs describes Set-Cookie attributes without depending on gin.
type CookieAttrs struct {
	Name     string
	Value    string
	Path     string
	Domain   string
	MaxAge   int
	Secure   bool
	HTTPOnly bool
	SameSite http.SameSite
}

// RefreshCookie builds HttpOnly refresh cookie attributes.
// development may pass secure=false. An empty name becomes "refresh_token" and
// an empty path "/"; pass the application's own values to narrow the cookie.
func RefreshCookie(name, value, path string, maxAgeSec int, secure bool) CookieAttrs {
	if name == "" {
		name = "refresh_token"
	}
	if path == "" {
		path = "/"
	}
	return CookieAttrs{
		Name:     name,
		Value:    value,
		Path:     path,
		MaxAge:   maxAgeSec,
		Secure:   secure,
		HTTPOnly: true,
		SameSite: http.SameSiteStrictMode,
	}
}

// Apply writes attrs onto an http.ResponseWriter via http.SetCookie.
func (a CookieAttrs) Apply(w http.ResponseWriter) {
	//nolint:gosec // G124: Secure is caller-controlled (false only in development); HttpOnly and SameSite come from RefreshCookie
	http.SetCookie(w, &http.Cookie{
		Name:     a.Name,
		Value:    a.Value,
		Path:     a.Path,
		Domain:   a.Domain,
		MaxAge:   a.MaxAge,
		Secure:   a.Secure,
		HttpOnly: a.HTTPOnly,
		SameSite: a.SameSite,
	})
}
