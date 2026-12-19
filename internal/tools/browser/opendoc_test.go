package browser

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"

	"github.com/xalgord/xalgorix/v4/internal/config"
)

// The document guard (tools.DocumentGuard): a browser tool that opens a URL and
// then works on the page it finds asks, in between, whether that page is one it
// may work on. The first tests need no browser. The rest drive a real Chromium
// against httptest servers on loopback and are skipped where none is installed.

func TestFrameURLIn(t *testing.T) {
	tree := &proto.PageFrameTree{
		Frame: &proto.PageFrame{ID: "root", URL: "https://lab.test/app"},
		ChildFrames: []*proto.PageFrameTree{
			{Frame: &proto.PageFrame{ID: "ad", URL: "https://ads.test/slot"}},
			{Frame: &proto.PageFrame{ID: "sso", URL: "https://sso.test/widget"}, ChildFrames: []*proto.PageFrameTree{
				{Frame: &proto.PageFrame{ID: "inner", URL: "https://sso.test/inner"}},
				nil,
				{},
			}},
		},
	}
	for id, want := range map[proto.PageFrameID]string{
		"root": "https://lab.test/app", "ad": "https://ads.test/slot", "sso": "https://sso.test/widget",
		"inner": "https://sso.test/inner", "gone": "", "": "",
	} {
		if got := frameURLIn(tree, id); got != want {
			t.Errorf("frameURLIn(%q) = %q, want %q", id, got, want)
		}
	}
	if got := frameURLIn(nil, "root"); got != "" {
		t.Errorf("a missing tree returned %q", got)
	}
}

func TestDocumentGuardWithoutABrowser(t *testing.T) {
	const ctxID = "unit-docguard-nobrowser"
	t.Cleanup(func() { CleanupContext(ctxID) })

	// A scan that never opened a browser has no open document, and asking does
	// not create a store for it.
	if urls, open := OpenDocumentURLs("unit-docguard-never-used"); open || urls != nil {
		t.Fatalf("OpenDocumentURLs for an unknown scan = %q, %v", urls, open)
	}
	browserStoresMu.RLock()
	_, created := browserStores["unit-docguard-never-used"]
	browserStoresMu.RUnlock()
	if created {
		t.Fatal("asking for the open document created a browser store")
	}
	if err := openDocumentRefusal("unit-docguard-never-used", "discover_client_routes"); err != nil {
		t.Fatalf("no store: %v", err)
	}
	if err := toolURLRefusal("unit-docguard-never-used", "discover_client_routes", "https://sso.test/"); err != nil {
		t.Fatalf("no store, no guard: %v", err)
	}

	// A bound guard is asked with the tool and the URL, and its answer is the answer.
	var asked []string
	guard := func(tool, rawURL string) error {
		asked = append(asked, tool+" "+rawURL)
		if strings.Contains(rawURL, "sso.test") {
			return errors.New("not a page of a target")
		}
		return nil
	}
	bindDocumentGuard(ctxID, guard)
	if err := toolURLRefusal(ctxID, "discover_client_routes", "https://lab.test/invite/"); err != nil {
		t.Fatalf("a URL the guard accepts: %v", err)
	}
	if err := toolURLRefusal(ctxID, "discover_client_routes", "https://sso.test/invite/"); err == nil || err.Error() != "not a page of a target" {
		t.Fatalf("a URL the guard refuses: %v", err)
	}
	if want := []string{"discover_client_routes https://lab.test/invite/", "discover_client_routes https://sso.test/invite/"}; fmt.Sprint(asked) != fmt.Sprint(want) {
		t.Fatalf("the guard was asked %q", asked)
	}
	// A nil guard leaves the bound one in place (a later call from a registry
	// without one must not disarm the scan).
	bindDocumentGuard(ctxID, nil)
	if documentGuardFor(ctxID) == nil {
		t.Fatal("binding a nil guard removed the scan's document guard")
	}
	// With a guard and a store but no page, there is still nothing open.
	if urls, open := OpenDocumentURLs(ctxID); open || urls != nil {
		t.Fatalf("OpenDocumentURLs with no page = %q, %v", urls, open)
	}
	asked = nil
	if err := openDocumentRefusal(ctxID, "credential_login"); err != nil || len(asked) != 0 {
		t.Fatalf("no page open: err=%v asked=%q", err, asked)
	}
}

// needChromium skips a test that drives a real browser where none is installed
// (the Go build image). The scanner image has one.
func needChromium(t *testing.T) {
	t.Helper()
	if p := config.Get().BrowserPath; p != "" {
		if _, err := os.Stat(p); err == nil {
			return
		}
	}
	if _, found := launcher.LookPath(); found {
		return
	}
	for _, p := range wellKnownBrowserPaths() {
		if _, err := os.Stat(p); err == nil {
			return
		}
	}
	t.Skip("no Chromium on this machine: this test drives a real browser")
}

// hitLog records the paths a test server was asked for.
type hitLog struct {
	mu    sync.Mutex
	paths []string
}

func (h *hitLog) add(p string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.paths = append(h.paths, p)
}

func (h *hitLog) all() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.paths...)
}

func (h *hitLog) has(sub string) bool {
	for _, p := range h.all() {
		if strings.Contains(p, sub) {
			return true
		}
	}
	return false
}

// angularApp serves a client-rendered page with one public dynamic route, the
// shape discover_client_routes checks automatically.
func angularApp(log *hitLog) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r.URL.Path)
		switch r.URL.Path {
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`/* angular.module */ window.routes = [{path:"/invite/:code"}];`))
		case "/favicon.ico":
			http.NotFound(w, r)
		default:
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html ng-cloak><body><h1>app</h1><script src="/app.js"></script></body></html>`))
		}
	})
}

// onlyHost is a document guard that accepts pages of one server and nothing
// else, as the agent's guard accepts pages of the engagement's targets.
func onlyHost(serverURL string, asked *[]string) func(tool, rawURL string) error {
	return func(tool, rawURL string) error {
		if asked != nil {
			*asked = append(*asked, rawURL)
		}
		if rawURL == "" {
			return errors.New(tool + " is refused: the address of the page it works on could not be read")
		}
		if strings.HasPrefix(rawURL, "about:") {
			return nil
		}
		if rawURL == serverURL || strings.HasPrefix(rawURL, serverURL+"/") {
			return nil
		}
		return errors.New(tool + " is refused: the page it works on, " + rawURL + ", is not a page of a target")
	}
}

func TestOpenDocumentURLsFollowsThePageAndTheFrame(t *testing.T) {
	needChromium(t)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><p id="where">other</p></body></html>`))
	}))
	defer other.Close()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/framed":
			_, _ = w.Write([]byte(`<html><body><iframe id="f" src="` + other.URL + `/widget"></iframe></body></html>`))
		default:
			_, _ = w.Write([]byte(`<html><body><p>target</p></body></html>`))
		}
	}))
	defer target.Close()

	ctxID := "int-opendoc"
	launchCtx(t, ctxID, target.URL+"/start")

	onPage := func(want string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			urls, open := OpenDocumentURLs(ctxID)
			ok := open && len(urls) > 0
			for _, u := range urls {
				if !strings.HasPrefix(u, want) {
					ok = false
				}
			}
			if ok {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("open document = %q (open=%v), want every address under %s", urls, open, want)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	onPage(target.URL + "/start")

	// The page takes the browser elsewhere by itself: the answer follows it, and
	// it is the browser's answer, not the page's script's.
	if _, err := action(ctxID, map[string]string{"command": "execute_js", "code": `() => { location.href = "` + other.URL + `/landing"; }`}); err != nil {
		t.Fatalf("script navigation: %v", err)
	}
	onPage(other.URL + "/landing")
	if _, err := action(ctxID, map[string]string{"command": "execute_js", "code": `() => { Object.defineProperty(document, "URL", {get: () => "` + target.URL + `/faked"}); history.replaceState(null, "", "/still-other"); }`}); err != nil {
		t.Fatalf("script: %v", err)
	}
	onPage(other.URL + "/still-other")

	// After an "iframe" command the document the tools act on is the frame's.
	if _, err := action(ctxID, map[string]string{"command": "goto", "url": target.URL + "/framed"}); err != nil {
		t.Fatalf("goto: %v", err)
	}
	onPage(target.URL + "/framed")
	if _, err := action(ctxID, map[string]string{"command": "iframe", "selector": "#f"}); err != nil {
		t.Fatalf("iframe: %v", err)
	}
	onPage(other.URL + "/widget")
	if _, err := action(ctxID, map[string]string{"command": "main_frame"}); err != nil {
		t.Fatalf("main_frame: %v", err)
	}
	onPage(target.URL + "/framed")

	if _, err := action(ctxID, map[string]string{"command": "close"}); err != nil {
		t.Fatalf("close: %v", err)
	}
	if urls, open := OpenDocumentURLs(ctxID); open || len(urls) != 0 {
		t.Fatalf("after close: %q open=%v", urls, open)
	}
}

func TestDiscoverClientRoutesStopsWhenThePageItOpenedIsNotATargets(t *testing.T) {
	needChromium(t)
	depLog, targetLog := &hitLog{}, &hitLog{}
	dep := httptest.NewServer(angularApp(depLog)) // a host the browser may load from, and no tool may test
	defer dep.Close()
	app := angularApp(targetLog)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sso": // the target sends the browser to the other host, as a sign-in redirect does
			targetLog.add(r.URL.Path)
			http.Redirect(w, r, dep.URL+"/login", http.StatusFound)
		case "/js-redirect":
			targetLog.add(r.URL.Path)
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><script>location.replace("` + dep.URL + `/login")</script></body></html>`))
		default:
			app.ServeHTTP(w, r)
		}
	}))
	defer target.Close()

	ctxID := "int-docguard-routes"
	t.Cleanup(func() { _, _ = browserActionWithContext(ctxID, map[string]string{"command": "close"}) })
	var asked []string
	bindDocumentGuard(ctxID, onlyHost(target.URL, &asked))

	// Control: on the target's own page the tool discovers the route and runs its
	// automatic check against the target.
	result, err := discoverClientRoutesAtURL(ctxID, target.URL+"/", "")
	if err != nil || result.Error != "" {
		t.Fatalf("route discovery on the target: result=%+v err=%v", result, err)
	}
	if checked, _ := result.Metadata["path_xss_auto_checked"].([]string); len(checked) != 1 || checked[0] != target.URL+"/invite/" {
		t.Fatalf("automatic check on the target: %+v", result.Metadata["path_xss_auto_checked"])
	}
	if !targetLog.has("/invite/") {
		t.Fatalf("the automatic check sent nothing to the target: %q", targetLog.all())
	}

	// The page the tool opened redirects to the other host. The browser may load
	// it; the tool reads nothing from it and sends nothing to it.
	for _, start := range []string{"/sso", "/js-redirect"} {
		before := len(depLog.all())
		result, err = discoverClientRoutesAtURL(ctxID, target.URL+start, "")
		if err != nil {
			t.Fatalf("%s: %v", start, err)
		}
		if !strings.Contains(result.Error, "discover_client_routes is refused: the page it works on, "+dep.URL+"/login, is not a page of a target") {
			t.Fatalf("%s: the tool worked on a page that is not a target's: %+v", start, result)
		}
		if result.Output != "" || result.Metadata != nil {
			t.Fatalf("%s: the refusal carries content of the page: %+v", start, result)
		}
		if got := depLog.all()[before:]; len(got) == 0 {
			t.Fatalf("%s: the browser never loaded the other host's page, so the test proves nothing", start)
		}
	}
	if depLog.has("/invite/") {
		t.Fatalf("the automatic check sent test requests to a host that is not a target: %q", depLog.all())
	}
	for _, p := range depLog.all() {
		if p != "/login" && p != "/app.js" && p != "/favicon.ico" {
			t.Fatalf("unexpected request to the other host: %q", depLog.all())
		}
	}

	// Each candidate the tool derives is asked about before it is opened: a
	// guard that refuses the candidate keeps the request from being sent.
	before := len(targetLog.all())
	bindDocumentGuard(ctxID, func(tool, rawURL string) error {
		if strings.Contains(rawURL, "/invite/") {
			return errors.New(tool + " is refused: not a page of a target")
		}
		return nil
	})
	result, err = discoverClientRoutesAtURL(ctxID, target.URL+"/", "")
	if err != nil || result.Error != "" {
		t.Fatalf("route discovery with a refused candidate: result=%+v err=%v", result, err)
	}
	if checked, _ := result.Metadata["path_xss_auto_checked"].([]string); len(checked) != 0 {
		t.Fatalf("a refused candidate was checked: %+v", checked)
	}
	if !strings.Contains(result.Output, target.URL+"/invite/: not checked: discover_client_routes is refused") {
		t.Fatalf("the result does not say the candidate was not checked: %s", result.Output)
	}
	for _, p := range targetLog.all()[before:] {
		if strings.Contains(p, "/invite/") {
			t.Fatalf("a refused candidate was requested: %q", targetLog.all()[before:])
		}
	}
}

func TestCredentialLoginAsksTheDocumentGuard(t *testing.T) {
	needChromium(t)
	idpLog := &hitLog{}
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idpLog.add(r.Method + " " + r.URL.Path)
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/authorize": // the third-party sign-in page
			http.SetCookie(w, &http.Cookie{Name: "idp_session", Value: "IDP-SECRET", Path: "/"})
			_, _ = w.Write([]byte(`<html><body><form method="post" action="/authorize/submit?back=` + r.URL.Query().Get("back") + `">
				<input name="username"><input type="password" name="password"><button type="submit">Sign in</button></form></body></html>`))
		case "/authorize/submit":
			if back := r.URL.Query().Get("back"); back != "" {
				http.Redirect(w, r, back, http.StatusSeeOther) // back to the application
				return
			}
			_, _ = w.Write([]byte(`<html><body>wrong password</body></html>`)) // the sign-in stays on the third party
		default:
			_, _ = w.Write([]byte(`<html><body>idp</body></html>`))
		}
	}))
	defer idp.Close()
	// The two servers share 127.0.0.1, and cookies ignore the port. The sign-in
	// host is addressed by another name so it is another site to the browser.
	idpURL := strings.Replace(idp.URL, "127.0.0.1", "localhost", 1)
	var target *httptest.Server
	target = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/login": // sends the browser to the third party, which sends it back
			http.Redirect(w, r, idpURL+"/authorize?back="+target.URL+"/callback", http.StatusFound)
		case "/login-stuck": // the third party never sends the browser back
			http.Redirect(w, r, idpURL+"/authorize", http.StatusFound)
		case "/callback":
			http.SetCookie(w, &http.Cookie{Name: "app_session", Value: "APP-OK", Path: "/"})
			_, _ = w.Write([]byte(`<html><body>signed in</body></html>`))
		default:
			_, _ = w.Write([]byte(`<html><body>app</body></html>`))
		}
	}))
	defer target.Close()

	ctxID := "int-docguard-login"
	t.Cleanup(func() { _, _ = browserActionWithContext(ctxID, map[string]string{"command": "close"}) })
	var asked []string
	guard := onlyHost(target.URL, &asked)
	login := func(loginURL string) (string, error) {
		return LoginAndCaptureCookies(ctxID, nil, LoginInput{
			LoginURL: loginURL, Username: "tester", Password: "pw-for-the-test", ClearCookiesFirst: true, DocumentGuard: guard,
		})
	}

	// The engine does not open a login page on a host that is not a target by
	// itself: nothing is sent.
	cookie, err := login(idpURL + "/authorize")
	if err == nil || cookie != "" || !strings.Contains(err.Error(), "credential_login is refused: the page it works on, "+idpURL+"/authorize, is not a page of a target") {
		t.Fatalf("a login URL on a host that is not a target: cookie=%q err=%v", cookie, err)
	}
	if got := idpLog.all(); len(got) != 0 {
		t.Fatalf("the refused login reached the host: %q", got)
	}

	// It starts on the target, follows the page to the third-party sign-in,
	// fills the credentials in there, and reads the session once the browser is
	// back on the target.
	cookie, err = login(target.URL + "/login")
	if err != nil {
		t.Fatalf("sign-in through the third party: %v", err)
	}
	if !strings.Contains(cookie, "app_session=APP-OK") {
		t.Fatalf("the application's session was not captured: %q", cookie)
	}
	if strings.Contains(cookie, "IDP-SECRET") {
		t.Fatalf("the third party's cookie became part of the scan's session: %q", cookie)
	}
	if !idpLog.has("POST /authorize/submit") {
		t.Fatalf("the credentials were never submitted to the sign-in page: %q", idpLog.all())
	}

	// A sign-in that ends on the third party gives the scan no session: that
	// page's cookies are not the application's.
	cookie, err = login(target.URL + "/login-stuck")
	if err == nil || cookie != "" || !strings.Contains(err.Error(), "is not a page of a target") {
		t.Fatalf("a sign-in that ended on the third party: cookie=%q err=%v", cookie, err)
	}

	// Without a guard the login behaves as before.
	cookie, err = LoginAndCaptureCookies(ctxID+"-plain", nil, LoginInput{LoginURL: target.URL + "/login", Username: "tester", Password: "pw-for-the-test"})
	t.Cleanup(func() { _, _ = browserActionWithContext(ctxID+"-plain", map[string]string{"command": "close"}) })
	if err != nil || !strings.Contains(cookie, "app_session=APP-OK") {
		t.Fatalf("login without a document guard: cookie=%q err=%v", cookie, err)
	}
}
