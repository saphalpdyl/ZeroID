package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func TestVerifyPKCE(t *testing.T) {
	verifier := strings.Repeat("a1B2-._~", 6) // 48 chars, allowed alphabet
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if !validChallenge(challenge) {
		t.Fatal("valid challenge rejected")
	}
	if !VerifyPKCE(verifier, challenge) {
		t.Fatal("correct verifier rejected")
	}
	for _, bad := range []string{verifier + "x", "short", strings.Repeat("a", 129), verifier[:47] + "!"} {
		if VerifyPKCE(bad, challenge) {
			t.Errorf("verifier %q accepted", bad)
		}
	}
	for _, c := range []string{"", "abc", challenge + "=", strings.Repeat("*", 43)} {
		if validChallenge(c) {
			t.Errorf("challenge %q accepted", c)
		}
	}
}

func TestValidState(t *testing.T) {
	for _, ok := range []string{"abcdefgh", "A1-_.~xyz", strings.Repeat("s", 256)} {
		if !validState(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "short", strings.Repeat("s", 257), "abc<script>", "abc def gh", "abcdefgh\r\n"} {
		if validState(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestValidateRegisteredRedirectURI(t *testing.T) {
	for _, ok := range []string{"https://app.example.com/auth/callback", "http://localhost:3000/auth/callback", "http://127.0.0.1:3000/cb"} {
		if err := ValidateRegisteredRedirectURI(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://evil.example.com/cb", "/relative", "https://u:p@app.example.com/cb", "https://app.example.com/cb#frag", "javascript:alert(1)", "ftp://x/y"} {
		if ValidateRegisteredRedirectURI(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Every page renders, contains no script, and escapes hostile input.
func TestTemplatesRenderAndEscape(t *testing.T) {
	pages, err := loadTemplates()
	if err != nil {
		t.Fatal(err)
	}
	evil := `"><script>alert(1)</script>`
	for name, tpl := range pages {
		d := pageData{"Title": "t", "CSRF": "tok", "Error": evil, "Notice": evil, "Email": evil, "Client": evil,
			"Token": "tok_tok_tok_tok_tok", "Codes": []string{evil}, "Continue": true, "Account": evil, "Secret": "ABCD",
			"Events": []eventRow{{Label: evil, IP: evil, When: "now"}}}
		var buf bytes.Buffer
		if err := tpl.Execute(&buf, d); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out := buf.String()
		if strings.Contains(out, "<script") {
			t.Errorf("%s: unescaped or literal <script> in output", name)
		}
		if strings.Contains(out, "<form") && !strings.Contains(out, `name="csrf"`) {
			t.Errorf("%s: form without CSRF field", name)
		}
	}
}
