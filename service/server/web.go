package server

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"html/template"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"zeroid/secure"
	"zeroid/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Cookies on ZeroID's own origin. The __Host- prefix makes browsers accept a
// cookie only with Secure, Path=/ and no Domain (no subdomain can plant or
// overwrite it). SameSite=Strict for everything that grants anything
// (session, ticket, CSRF). The authorization-request cookie is Lax: the user
// arrives from the application's site, and browsers withhold Strict cookies
// for the whole redirect chain that follows. It only holds a random ID that
// points at server-side parameters, so sending it on a top-level navigation
// grants nothing.
const (
	ssoCookie     = "__Host-zeroid_sso"     // session on ZeroID itself; DB holds SHA-256
	ticketCookie  = "__Host-zeroid_ticket"  // login (60 s) / enrollment (10 min) ticket
	authReqCookie = "__Host-zeroid_authreq" // pending /authorize request (10 min) — the one Lax cookie
	csrfCookie    = "__Host-zeroid_csrf"    // signed double-submit CSRF token
)

// loadTemplates parses each page together with the shared layout.
// html/template escapes every value by context (HTML, attribute, URL).
func loadTemplates() (map[string]*template.Template, error) {
	names, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	pages := map[string]*template.Template{}
	for _, n := range names {
		base := strings.TrimSuffix(strings.TrimPrefix(n, "templates/"), ".html")
		if base == "layout" {
			continue
		}
		t, err := template.New("layout.html").ParseFS(templateFS, "templates/layout.html", n)
		if err != nil {
			return nil, err
		}
		pages[base] = t
	}
	return pages, nil
}

func staticHandler() http.Handler {
	sub, _ := fs.Sub(staticFS, "static")
	files := http.FileServerFS(sub)
	return http.StripPrefix("/static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") || r.URL.Path == "" { // no directory listings
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=3600")
		files.ServeHTTP(w, r)
	}))
}

// basePolicy: no scripts at all, styles and images only from ZeroID (plus
// the data: URI of the enrollment QR code), forms only to ZeroID.
const basePolicy = "default-src 'none'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'"

func (s *Server) pageHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", basePolicy+"; form-action 'self'"+s.upgradeDirective())
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		// same-origin, not no-referrer: under no-referrer browsers send
		// "Origin: null" on form POSTs, which would defeat the Origin check.
		// Other sites still never receive a referrer from ZeroID.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Cache-Control", "no-store")
		if strings.HasPrefix(s.cfg.PublicURL, "https://") {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) upgradeDirective() string {
	if strings.HasPrefix(s.cfg.PublicURL, "https://") {
		return "; upgrade-insecure-requests"
	}
	return ""
}

// publicRoute is one entry of the public deny-by-default route table.
type publicRoute struct {
	pattern  string
	fields   []string // POST: the only form fields accepted (besides csrf)
	session  bool     // needs a ZeroID session
	freshMFA bool     // ...with a TOTP check in the last 5 minutes
	h        func(w http.ResponseWriter, r *http.Request, rc *reqCtx, f url.Values)
}

func (s *Server) wrapPublic(rt publicRoute) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), RequestTimeout)
		defer cancel()
		r = r.WithContext(ctx)
		rc := &reqCtx{ip: remoteIP(r), ua: truncate(r.UserAgent(), 512)}

		if err := s.limit(ctx, rc, r.URL.Path, ruleGlobalIP, rc.ip, ""); err != nil {
			s.renderLimited(w, r, rc, err)
			return
		}
		var form url.Values
		if r.Method == http.MethodPost {
			var ok bool
			if form, ok = s.parseForm(w, r, rc, rt.fields); !ok {
				return
			}
		}
		if rt.session {
			sess, ok := s.ssoSession(r)
			if !ok {
				clearCookie(w, ssoCookie)
				http.Redirect(w, r, "/login?m=signin", http.StatusSeeOther)
				return
			}
			rc.sess = sess
			if rt.freshMFA && (sess.MFAAt == nil || s.now().Sub(*sess.MFAAt) > FreshMFAWindow) {
				http.Redirect(w, r, "/account?m=mfa", http.StatusSeeOther)
				return
			}
		}
		rt.h(w, r, rc, form)
	})
}

// parseForm enforces, for every POST: urlencoded body under 8 KB, a
// same-origin Origin header, a valid signed CSRF token matching the cookie,
// only the expected fields, and each field at most once.
func (s *Server) parseForm(w http.ResponseWriter, r *http.Request, rc *reqCtx, fields []string) (url.Values, bool) {
	reject := func(status int, reason, text string) (url.Values, bool) {
		if reason != "" {
			_ = s.audit(r.Context(), rc, store.Event{Type: store.EventCSRFRejected, Success: false,
				Detail: map[string]any{"reason": reason, "path": r.URL.Path}})
		}
		s.renderMessage(w, r, rc, status, "Request blocked", "", text)
		return nil, false
	}
	if r.Header.Get("Origin") != s.cfg.PublicOrigin {
		return reject(http.StatusForbidden, "bad_origin", "This form was submitted from another site and was blocked. Go back, reload the page and try again.")
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" {
		return reject(http.StatusUnsupportedMediaType, "", "Unsupported request.")
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxBodyBytes)
	if err := r.ParseForm(); err != nil {
		return reject(http.StatusBadRequest, "", "Malformed request.")
	}
	for k, v := range r.PostForm {
		if (k != "csrf" && !slices.Contains(fields, k)) || len(v) != 1 {
			return reject(http.StatusBadRequest, "", "Unexpected form data.")
		}
	}
	tok := r.PostForm.Get("csrf")
	c, err := r.Cookie(csrfCookie)
	if err != nil || tok == "" || tok != c.Value || !secure.ValidCSRFToken(s.csrfKey, tok) {
		return reject(http.StatusForbidden, "token_mismatch", "Your security token expired. Go back, reload the page and try again.")
	}
	return r.PostForm, true
}

// ssoSession validates the ZeroID session cookie (scope: ZeroID itself).
func (s *Server) ssoSession(r *http.Request) (*store.Session, bool) {
	raw := cookieValue(r, ssoCookie)
	if len(raw) < 16 {
		return nil, false
	}
	sess, err := s.store.ValidateScopedSession(r.Context(), secure.HashToken(raw), "", SessionIdle)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Error("validate sso session", "err", err)
		}
		return nil, false
	}
	return &sess, true
}

// pageData is what templates receive. Keys used by the layout: Title, CSRF,
// Error, Notice, Client.
type pageData map[string]any

// render executes a page into a buffer first (no half-written pages), sets
// the CSRF cookie the page's forms will echo, and widens form-action to the
// relying party's origin during an authorization (the post-login redirect
// back to it is subject to form-action).
func (s *Server) render(w http.ResponseWriter, r *http.Request, rc *reqCtx, status int, page string, d pageData) {
	t, ok := s.pages[page]
	if !ok {
		s.log.Error("unknown template", "page", page)
		http.Error(w, "Something went wrong.", http.StatusInternalServerError)
		return
	}
	if d == nil {
		d = pageData{}
	}
	tok, err := s.csrfToken(w, r)
	if err != nil {
		http.Error(w, "Something went wrong.", http.StatusInternalServerError)
		return
	}
	d["CSRF"] = tok
	formAction := "'self'"
	if ar := s.pendingAuthRequest(r); ar != nil {
		d["Client"] = ar.ClientID
		if u, err := url.Parse(ar.RedirectURI); err == nil {
			formAction += " " + u.Scheme + "://" + u.Host
		}
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, d); err != nil {
		s.log.Error("render", "page", page, "err", err)
		http.Error(w, "Something went wrong.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Security-Policy", basePolicy+"; form-action "+formAction+s.upgradeDirective())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes()) // nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter -- buffered html/template output (already escaped)
}

// renderMessage shows a simple notice or error page.
func (s *Server) renderMessage(w http.ResponseWriter, r *http.Request, rc *reqCtx, status int, title, notice, errText string) {
	s.render(w, r, rc, status, "message", pageData{"Title": title, "Notice": notice, "Error": errText})
}

func (s *Server) renderLimited(w http.ResponseWriter, r *http.Request, rc *reqCtx, err error) {
	var lim errLimited
	if errors.As(err, &lim) {
		w.Header().Set("Retry-After", itoa(int(lim.retryAfter.Seconds())+1))
		s.renderMessage(w, r, rc, http.StatusTooManyRequests, "Slow down", "", lim.Error())
		return
	}
	s.renderMessage(w, r, rc, http.StatusServiceUnavailable, "Temporarily unavailable", "", "ZeroID is temporarily unavailable. Please try again shortly.")
}

// pageError logs the real error and shows a generic page: database or
// crypto details never reach the browser.
func (s *Server) pageError(w http.ResponseWriter, r *http.Request, rc *reqCtx, where string, err error) {
	s.log.Error("internal error", "where", where, "err", err)
	s.renderMessage(w, r, rc, http.StatusInternalServerError, "Something went wrong", "", "Something went wrong on our side. Please try again.")
}

// csrfToken returns the current signed token, issuing a new cookie if needed.
func (s *Server) csrfToken(w http.ResponseWriter, r *http.Request) (string, error) {
	if c, err := r.Cookie(csrfCookie); err == nil && secure.ValidCSRFToken(s.csrfKey, c.Value) {
		return c.Value, nil
	}
	tok, err := secure.NewCSRFToken(s.csrfKey)
	if err != nil {
		return "", err
	}
	setCookie(w, csrfCookie, tok, 12*time.Hour)
	return tok, nil
}

// pendingAuthRequest returns the authorization request the browser is in
// the middle of, if any.
func (s *Server) pendingAuthRequest(r *http.Request) *store.AuthRequest {
	raw := cookieValue(r, authReqCookie)
	if len(raw) < 16 {
		return nil
	}
	ar, err := s.store.GetAuthRequest(r.Context(), secure.HashToken(raw))
	if err != nil {
		return nil
	}
	return &ar
}

// setCookie writes a ZeroID cookie: HttpOnly (the pages have no scripts at
// all, so even the CSRF token needs no script access), Secure, Strict.
func setCookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: int(maxAge / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
}

// setLaxCookie is setCookie with SameSite=Lax (authorization request only).
func setLaxCookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: int(maxAge / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
}

func clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
}

func cookieValue(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil || len(c.Value) > 128 {
		return ""
	}
	return c.Value
}

func itoa(n int) string { return strconv.Itoa(n) }

// Fixed notices selected by a short code in the query string. User input is
// never reflected into a page this way.
var notices = map[string]string{
	"verified":  "Email verified. Sign in to set up your authenticator.",
	"reset":     "Password changed and all sessions were signed out. Sign in with your new password.",
	"signedout": "You have been signed out of ZeroID.",
	"signin":    "Please sign in to continue.",
	"expired":   "Your sign-in attempt expired. Please enter your password again.",
	"locked":    "Too many failed attempts. This account is temporarily locked; try again in 15 minutes.",
	"stepup":    "Confirmed. Sensitive actions are unlocked for 5 minutes.",
	"mfa":       "Confirm with your authenticator code first.",
	"revoked":   "All sessions were signed out, including sessions in connected apps.",
}
