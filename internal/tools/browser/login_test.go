package browser

import (
	"testing"

	"github.com/go-rod/rod/lib/proto"
)

func TestLoginInputValid(t *testing.T) {
	cases := []struct {
		name string
		in   LoginInput
		want bool
	}{
		{"empty", LoginInput{}, false},
		{"url only", LoginInput{LoginURL: "https://x/login"}, false},
		{"missing password", LoginInput{LoginURL: "https://x/login", Username: "u"}, false},
		{"blank url", LoginInput{LoginURL: "   ", Username: "u", Password: "p"}, false},
		{"complete", LoginInput{LoginURL: "https://x/login", Username: "u", Password: "p"}, true},
	}
	for _, c := range cases {
		if got := c.in.valid(); got != c.want {
			t.Errorf("%s: valid()=%v want %v", c.name, got, c.want)
		}
	}
}

func TestLoginAndCaptureRejectsIncomplete(t *testing.T) {
	// An incomplete login must fail fast without touching the browser.
	if _, err := LoginAndCaptureCookies("ctx-test", nil, LoginInput{LoginURL: "https://x/login"}); err == nil {
		t.Error("expected error for an incomplete login input")
	}
}

// A non-http(s) login_url must be rejected before the browser is touched, so a
// file:, javascript:, data: or schemeless URL is never navigated.
func TestLoginRejectsNonHTTPURL(t *testing.T) {
	for _, bad := range []string{"file:///etc/passwd", "javascript:alert(1)", "data:text/html,x", "ftp://x/login", "app.example.com/login"} {
		if _, err := LoginAndCaptureCookies("ctx-test", nil, LoginInput{LoginURL: bad, Username: "u", Password: "p"}); err == nil {
			t.Errorf("non-http(s) login_url %q was accepted, want error", bad)
		}
	}
}

func ck(pairs ...string) []*proto.NetworkCookie {
	var cs []*proto.NetworkCookie
	for i := 0; i+1 < len(pairs); i += 2 {
		cs = append(cs, &proto.NetworkCookie{Name: pairs[i], Value: pairs[i+1]})
	}
	return cs
}

// renderAuthCookieHeader is the false-success guard: only a NEW or CHANGED
// cookie (vs. the pre-submit baseline) counts as a successful login.
func TestRenderAuthCookieHeader(t *testing.T) {
	cases := []struct {
		name   string
		before map[string]string
		after  []*proto.NetworkCookie
		want   string
	}{
		{"new session cookie from empty baseline", map[string]string{}, ck("SID", "abc"), "Cookie: SID=abc"},
		{"pre-existing csrf only is NOT a login", map[string]string{"csrf": "t1"}, ck("csrf", "t1"), ""},
		{"csrf unchanged but a new session cookie appeared", map[string]string{"csrf": "t1"}, ck("csrf", "t1", "SID", "xyz"), "Cookie: csrf=t1; SID=xyz"},
		{"a changed value counts as a login", map[string]string{"SID": "old"}, ck("SID", "new"), "Cookie: SID=new"},
		{"nil baseline (snapshot failed) fails safe", nil, ck("SID", "abc"), ""},
		{"no cookies after submit", map[string]string{}, nil, ""},
	}
	for _, c := range cases {
		if got := renderAuthCookieHeader(c.after, c.before); got != c.want {
			t.Errorf("%s: renderAuthCookieHeader=%q want %q", c.name, got, c.want)
		}
	}
}

func TestCookieMapFrom(t *testing.T) {
	m := cookieMapFrom([]*proto.NetworkCookie{{Name: "a", Value: "1"}, {Name: "", Value: "skip"}, nil, {Name: "a", Value: "dup-ignored"}})
	if len(m) != 1 || m["a"] != "1" {
		t.Fatalf("cookieMapFrom=%v, want {a:1} (empty/nil skipped, first value kept)", m)
	}
}
