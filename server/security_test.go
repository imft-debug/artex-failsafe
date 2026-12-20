package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
}

func TestExtractTokenIgnoresCookieAndQueryOnWrites(t *testing.T) {
	r := httptest.NewRequest("POST", "/api/tools?token=q", nil)
	r.AddCookie(&http.Cookie{Name: "artex_token", Value: "c"})
	if got := extractToken(r); got != "" {
		t.Fatalf("POST with cookie/query token must not authenticate, got %q", got)
	}
	r = httptest.NewRequest("GET", "/api/logs/stream?token=q", nil)
	r.AddCookie(&http.Cookie{Name: "artex_token", Value: "c"})
	if got := extractToken(r); got != "q" {
		t.Fatalf("GET should accept ?token= for SSE, got %q", got)
	}
	r = httptest.NewRequest("POST", "/api/tools", nil)
	r.Header.Set("Authorization", "Bearer h")
	if got := extractToken(r); got != "h" {
		t.Fatalf("bearer header must work, got %q", got)
	}
}

func TestCORSRejectsForeignOriginWrites(t *testing.T) {
	h := cors(okHandler())
	cases := []struct {
		method, origin string
		want           int
		acao           bool
	}{
		{"POST", "http://localhost:3000", 403, false}, // other localhost port: CSRF
		{"DELETE", "https://evil.example", 403, false},
		{"POST", "http://127.0.0.1:8787", 200, true}, // same origin as Host
		{"POST", "", 200, false},                     // non-browser client
		{"GET", "https://evil.example", 200, false},  // read allowed, but no ACAO
		{"OPTIONS", "https://evil.example", 403, false},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, "http://127.0.0.1:8787/api/tools", nil)
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s from %q: status %d want %d", c.method, c.origin, w.Code, c.want)
		}
		if got := w.Header().Get("Access-Control-Allow-Origin") != ""; got != c.acao {
			t.Errorf("%s from %q: ACAO present=%v want %v", c.method, c.origin, got, c.acao)
		}
		if w.Header().Get("Access-Control-Allow-Origin") == "*" {
			t.Errorf("wildcard ACAO must never be sent")
		}
	}
}

func TestCORSAllowlistFromEnv(t *testing.T) {
	t.Setenv("ARTEX_CORS_ORIGINS", "http://localhost:5173")
	r := httptest.NewRequest("POST", "http://localhost:8787/api/x", nil)
	r.Header.Set("Origin", "http://localhost:5173")
	w := httptest.NewRecorder()
	cors(okHandler()).ServeHTTP(w, r)
	if w.Code != 200 || w.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatalf("allowlisted origin rejected: %d %q", w.Code, w.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestHostGuard(t *testing.T) {
	h := HostGuard(okHandler())
	for host, want := range map[string]int{
		"127.0.0.1:8787":          200,
		"localhost:8787":          200,
		"[::1]:8787":              200,
		"192.168.1.20:8787":       200,
		"rebind.attacker.tld":     421,
		"console.example.com:443": 421,
	} {
		r := httptest.NewRequest("POST", "/api/auth/init", nil)
		r.Host = host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("host %q: status %d want %d", host, w.Code, want)
		}
	}
	t.Setenv("ARTEX_ALLOWED_HOSTS", "console.example.com")
	r := httptest.NewRequest("GET", "/", nil)
	r.Host = "console.example.com:443"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("allowlisted host rejected: %d", w.Code)
	}
}

func TestLoginLimiter(t *testing.T) {
	l := &loginLimiter{hits: map[string][]time.Time{}}
	for i := 0; i < loginMaxFailures; i++ {
		if l.blocked("1.2.3.4") {
			t.Fatalf("blocked after %d failures", i)
		}
		l.fail("1.2.3.4")
	}
	if !l.blocked("1.2.3.4") {
		t.Fatal("should block after max failures")
	}
	if l.blocked("5.6.7.8") {
		t.Fatal("other clients must not be affected")
	}
	l.reset("1.2.3.4")
	if l.blocked("1.2.3.4") {
		t.Fatal("reset should clear failures")
	}
}

func TestRotateJWTKeyRevokesTokensAndWritesThroughSymlink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "keys", "jwt.key")
	if err := os.MkdirAll(filepath.Dir(real), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(real, []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "jwt.key")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), jwtKeyPath: link}
	old, err := signJWT(s.currentJWTKey())
	if err != nil {
		t.Fatal(err)
	}
	key, err := s.rotateJWTKey()
	if err != nil {
		t.Fatal(err)
	}
	if verifyJWT(old, s.currentJWTKey()) {
		t.Fatal("token issued before rotation must be rejected")
	}
	fresh, _ := signJWT(key)
	if !verifyJWT(fresh, s.currentJWTKey()) {
		t.Fatal("fresh token must verify")
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("rotation must not replace the symlink")
	}
	if got, _ := os.ReadFile(real); string(got) != string(key) {
		t.Fatal("new key must be persisted at the symlink target")
	}
}

func TestScrubSecretEnv(t *testing.T) {
	t.Setenv("ARTEX_PG_DSN", "postgres://u:p@h/db")
	t.Setenv("ANTHROPIC_API_KEY", "sk-test")
	ScrubSecretEnv()
	for _, k := range []string{"ARTEX_PG_DSN", "ANTHROPIC_API_KEY"} {
		if _, ok := os.LookupEnv(k); ok {
			t.Errorf("%s still set", k)
		}
	}
}
