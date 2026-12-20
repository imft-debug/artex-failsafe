package server

// FailSafe hardening for the HTTP surface.
//
//   - cors: no wildcard. Access-Control-Allow-Origin is only sent for the
//     console's own origin or an origin listed in ARTEX_CORS_ORIGINS, and
//     state-changing requests carrying a foreign Origin are rejected (CSRF).
//   - HostGuard: rejects requests whose Host header is a DNS name that is not
//     localhost or listed in ARTEX_ALLOWED_HOSTS. This blocks DNS-rebinding
//     pages from talking to a loopback-bound console (notably the unauthenticated
//     first-run /api/auth/init).
//   - loginLimiter: per-client throttle on password guesses.

import (
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// splitEnvList parses a comma/space separated env var into lower-cased entries.
func splitEnvList(name string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(os.Getenv(name), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		if f = strings.ToLower(strings.TrimRight(strings.TrimSpace(f), "/")); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// originAllowed reports whether a browser Origin may call the API: the console's
// own origin (Origin host equals the request Host) or an explicit allowlist entry
// in ARTEX_CORS_ORIGINS (e.g. "http://localhost:5173" for `next dev`).
func originAllowed(origin string, r *http.Request) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	o := strings.ToLower(strings.TrimRight(origin, "/"))
	for _, a := range splitEnvList("ARTEX_CORS_ORIGINS") {
		if a == o {
			return true
		}
	}
	return false
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		w.Header().Add("Vary", "Origin")
		allowed := origin != "" && originAllowed(origin, r)
		if allowed {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		}
		if r.Method == http.MethodOptions {
			if origin != "" && !allowed {
				writeErr(w, 403, "跨域来源不被允许")
				return
			}
			w.WriteHeader(204)
			return
		}
		// Browsers always send Origin on cross-origin POST/PUT/DELETE. A foreign
		// origin on a state-changing request is a CSRF attempt; refuse it even if
		// it somehow carries credentials.
		if origin != "" && !allowed && !safeMethod(r.Method) {
			writeErr(w, 403, "跨域来源不被允许")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// hostAllowed accepts IP literals, localhost / *.localhost, and any host in
// ARTEX_ALLOWED_HOSTS ("*" disables the check). DNS rebinding needs an
// attacker-controlled DNS name, so IP literals stay usable for LAN access.
func hostAllowed(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "" {
		return false
	}
	if net.ParseIP(host) != nil || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	for _, a := range splitEnvList("ARTEX_ALLOWED_HOSTS") {
		if a == "*" || a == host {
			return true
		}
	}
	return false
}

// HostGuard wraps the whole HTTP handler with the Host-header check. Behind a
// reverse proxy on a domain, set ARTEX_ALLOWED_HOSTS=console.example.com.
func HostGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hostAllowed(r.Host) {
			http.Error(w, "host not allowed: set ARTEX_ALLOWED_HOSTS to the console's domain", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---------- password-guess throttling ----------

const (
	loginMaxFailures = 10
	loginWindow      = 15 * time.Minute
)

type loginLimiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

var authLimiter = &loginLimiter{hits: map[string][]time.Time{}}

func clientKey(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

func (l *loginLimiter) prune(key string, now time.Time) []time.Time {
	kept := l.hits[key][:0]
	for _, t := range l.hits[key] {
		if now.Sub(t) < loginWindow {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(l.hits, key)
		return nil
	}
	l.hits[key] = kept
	return kept
}

// blocked reports whether the client has used up its failed attempts.
func (l *loginLimiter) blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.prune(key, time.Now())) >= loginMaxFailures
}

func (l *loginLimiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.prune(key, now)
	l.hits[key] = append(l.hits[key], now)
}

func (l *loginLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.hits, key)
}

// ---------- secrets in the process environment ----------

// sensitiveEnv are read once at startup (config.PostgresDSN, agent.FromEnv).
// After that they only leak into every agent shell, custom tool and MCP child.
var sensitiveEnv = []string{"ARTEX_PG_DSN", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "ARTEX_LLM_PROXY"}

// ScrubSecretEnv removes startup-only secrets from this process's environment
// so child processes (agent Bash, custom tools, MCP servers) don't inherit them.
// Call it after New() has consumed them.
func ScrubSecretEnv() {
	for _, k := range sensitiveEnv {
		_ = os.Unsetenv(k)
	}
}
