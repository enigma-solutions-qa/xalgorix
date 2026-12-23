package browser

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"

	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// Credential login: when the operator supplies a login URL + username/password
// instead of a pre-captured session, the engine drives the embedded browser to
// log in at scan start, captures the resulting session cookie, and folds it
// into the session-auth spec (role A, or role B for IDOR/BOLA). This lets an
// operator who has credentials — but not a copied cookie or a logged-in HAR —
// still exercise the post-login attack surface.
//
// The login runs through the SAME scope guard http_request and browser_action
// use (bindDialGuard below), so the login navigation, its redirects and every
// subresource are held to the engagement scope and cannot reach the operator's
// own machine or internal network.

// LoginInput describes one operator-supplied credential login.
type LoginInput struct {
	LoginURL string
	Username string
	Password string
	// Optional CSS selectors. When empty, a small set of conventional
	// candidates is tried (see the *Candidates vars below), which covers the
	// common username/password/submit shapes. Supply them for pages the
	// heuristics miss (custom components, multi-step flows).
	UsernameSelector string
	PasswordSelector string
	SubmitSelector   string
	// ClearCookiesFirst wipes the browser profile's cookies before navigating,
	// so a login does not inherit a previous identity's session. Used for the
	// second account (role B) so its capture is clean.
	ClearCookiesFirst bool
}

func (in LoginInput) valid() bool {
	return strings.TrimSpace(in.LoginURL) != "" &&
		in.Username != "" && in.Password != ""
}

var usernameSelectorCandidates = []string{
	`input[autocomplete="username"]`,
	`input[type="email"]`,
	`input[name="username"]`,
	`input[name="email"]`,
	`input[name="user"]`,
	`input[name="login"]`,
	`input[id="username"]`,
	`input[id="email"]`,
	`input[id="user"]`,
	`input[type="text"]`,
}

var passwordSelectorCandidates = []string{
	`input[type="password"]`,
	`input[autocomplete="current-password"]`,
	`input[name="password"]`,
	`input[id="password"]`,
}

// LoginAndCaptureCookies drives the scan's embedded browser to in.LoginURL,
// fills the username and password, submits the form, and returns a
// "Cookie: name=value; …" header line for the session the login established —
// the exact format an operator would otherwise paste into target_auth, so the
// rest of the pipeline treats a credential login and a pasted cookie
// identically.
//
// It returns ("", nil) when the login established no NEW or changed session
// cookie (the caller then continues unauthenticated for that role rather than
// failing the scan) — a cookie that was already present before submit, such as
// a CSRF token set on page load, is NOT mistaken for a successful login. It
// returns a non-nil error when the browser could not be driven (launch failure,
// fields not found, a non-http(s) login_url) or when an unexpected page shape
// makes a browser action panic: the panic is recovered and returned as an error
// so a malformed login page can never crash the scan. It never returns the
// password; callers must register it for redaction before calling.
func LoginAndCaptureCookies(ctxID string, guard tools.DialGuard, in LoginInput) (string, error) {
	if !in.valid() {
		return "", fmt.Errorf("credential login requires login_url, username and password")
	}
	in.LoginURL = strings.TrimSpace(in.LoginURL)
	// Reject anything but http(s) before touching the browser: a file:,
	// javascript:, data: or schemeless login_url must never be navigated.
	if u, perr := url.Parse(in.LoginURL); perr != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("credential login requires an http(s) login_url")
	}

	var cookieLine string
	_, err := withBrowserTransportRecovery(ctxID, func() (res tools.Result, ferr error) {
		// A malformed page can make a go-rod Must* call (e.g. in submitForm)
		// panic with a non-transport error, which withBrowserTransportRecovery
		// would re-panic and crash the scan. Recover here and return it as an
		// error: a failed login must degrade to "continue unauthenticated".
		defer func() {
			if r := recover(); r != nil {
				ferr = fmt.Errorf("credential login aborted (unexpected page shape): %v", r)
			}
		}()

		// Apply the scan's local-network guard to this scan's browser store
		// before it launches, exactly as browserActionForRegistry does.
		bindDialGuard(ctxID, guard)

		if _, e := launchBrowser(ctxID, in.LoginURL, ""); e != nil {
			return tools.Result{}, fmt.Errorf("launch login browser: %w", e)
		}
		s := getBrowserStoreByID(ctxID)
		if s.page == nil {
			return tools.Result{}, fmt.Errorf("browser not launched")
		}

		if in.ClearCookiesFirst {
			_ = proto.NetworkClearBrowserCookies{}.Call(s.page)
			if _, e := navigateTo(ctxID, in.LoginURL); e != nil {
				return tools.Result{}, fmt.Errorf("re-open login page: %w", e)
			}
		}

		if _, e := fillFirstField(ctxID, in.UsernameSelector, usernameSelectorCandidates, in.Username); e != nil {
			return tools.Result{}, fmt.Errorf("username field: %w", e)
		}
		if _, e := fillFirstField(ctxID, in.PasswordSelector, passwordSelectorCandidates, in.Password); e != nil {
			return tools.Result{}, fmt.Errorf("password field: %w", e)
		}

		// Snapshot cookies JUST before submit so we can tell a session cookie
		// the login established from one that was already there (CSRF, consent).
		before := cookieSnapshot(s.page)
		if _, e := submitForm(ctxID, in.SubmitSelector); e != nil {
			return tools.Result{}, fmt.Errorf("submit login: %w", e)
		}

		cookieLine = authCookieHeader(s.page, before)
		return tools.Result{}, nil
	})
	if err != nil {
		return "", err
	}
	return cookieLine, nil
}

// fillFirstField types text into the first matching field. An explicit selector
// is tried alone; otherwise each candidate is probed with a short timeout so a
// page missing one shape falls through to the next quickly. Returns the
// selector used.
func fillFirstField(ctxID, explicit string, candidates []string, text string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		if typeShort(ctxID, explicit, text) {
			return explicit, nil
		}
		return "", fmt.Errorf("selector %q not found or not fillable", explicit)
	}
	for _, sel := range candidates {
		if typeShort(ctxID, sel, text) {
			return sel, nil
		}
	}
	return "", fmt.Errorf("no matching field (tried %d conventional selectors — supply an explicit selector)", len(candidates))
}

// typeShort fills a field with a short per-attempt timeout, using the
// non-panicking rod element API so a missing candidate is a clean miss rather
// than a crash. Returns false when the element is absent or cannot be filled.
func typeShort(ctxID, selector, text string) bool {
	s := getBrowserStoreByID(ctxID)
	if s.page == nil {
		return false
	}
	el, err := s.page.Timeout(2 * time.Second).Element(parseSelector(selector))
	if err != nil || el == nil {
		return false
	}
	if err := el.ScrollIntoView(); err != nil {
		return false
	}
	if err := el.SelectAllText(); err != nil {
		// A pristine field may have nothing to select — not fatal.
		_ = err
	}
	return el.Input(text) == nil
}

// cookieSnapshot reads the page's current cookies as a name→value map, used as
// the pre-submit baseline. A read error returns nil — a nil baseline makes
// authCookieHeader report no login (fail safe) rather than risk treating a
// pre-existing cookie as a freshly established session.
func cookieSnapshot(page *rod.Page) map[string]string {
	cookies, err := page.Cookies([]string{})
	if err != nil {
		return nil
	}
	return cookieMapFrom(cookies)
}

// cookieMapFrom reduces a CDP cookie list to a name→value map, keeping the first
// value seen for a repeated name (matching the header the pipeline builds).
func cookieMapFrom(cookies []*proto.NetworkCookie) map[string]string {
	m := make(map[string]string, len(cookies))
	for _, c := range cookies {
		if c == nil || c.Name == "" {
			continue
		}
		if _, ok := m[c.Name]; !ok {
			m[c.Name] = c.Value
		}
	}
	return m
}

// authCookieHeader reads the page's cookies (via CDP, so HttpOnly session
// cookies are included) and renders them as one "Cookie: n1=v1; n2=v2" header
// line — but only when the login actually established a session, i.e. at least
// one cookie is new or changed relative to `before` (the cookies present just
// before submit). This is the false-success guard: a page that merely carried a
// pre-existing cookie yields "", so the caller treats the login as failed.
func authCookieHeader(page *rod.Page, before map[string]string) string {
	cookies, err := page.Cookies([]string{})
	if err != nil {
		return ""
	}
	return renderAuthCookieHeader(cookies, before)
}

// renderAuthCookieHeader is the pure decision behind authCookieHeader, split out
// so the new-or-changed-cookie logic is testable without a live browser. A nil
// `before` (the snapshot could not be read) means the baseline is unknown, so it
// returns "" rather than risk a false success.
func renderAuthCookieHeader(cookies []*proto.NetworkCookie, before map[string]string) string {
	if before == nil {
		return ""
	}
	seen := make(map[string]bool, len(cookies))
	pairs := make([]string, 0, len(cookies))
	changed := false
	for _, c := range cookies {
		if c == nil || c.Name == "" || seen[c.Name] {
			continue
		}
		seen[c.Name] = true
		if prev, ok := before[c.Name]; !ok || prev != c.Value {
			changed = true
		}
		pairs = append(pairs, c.Name+"="+c.Value)
	}
	if len(pairs) == 0 || !changed {
		return ""
	}
	return "Cookie: " + strings.Join(pairs, "; ")
}
