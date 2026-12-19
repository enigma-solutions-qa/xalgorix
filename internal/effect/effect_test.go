package effect

import (
	"strings"
	"testing"
)

func TestHTTPClassification(t *testing.T) {
	cases := []struct {
		name string
		req  HTTP
		want Class
		why  string
	}{
		{"plain GET", HTTP{Method: "GET", URL: "https://lab.invalid/api/users"}, ReadOnly, ""},
		{"no method is GET", HTTP{URL: "https://lab.invalid/"}, ReadOnly, ""},
		{"lower case, padded", HTTP{Method: " get ", URL: "https://lab.invalid/"}, ReadOnly, ""},
		{"HEAD", HTTP{Method: "HEAD", URL: "https://lab.invalid/"}, ReadOnly, ""},
		{"OPTIONS", HTTP{Method: "OPTIONS", URL: "https://lab.invalid/"}, ReadOnly, ""},
		{"GET with a query", HTTP{Method: "GET", URL: "https://lab.invalid/search?q=apple&page=2"}, ReadOnly, ""},
		// A search for the word is still a search.
		{"GET searching for a destructive word", HTTP{Method: "GET", URL: "https://lab.invalid/search?q=delete+account"}, ReadOnly, ""},
		{"GET with ordinary headers", HTTP{Method: "GET", URL: "https://lab.invalid/", Headers: `{"Accept":"application/json","Authorization":"Bearer x"}`}, ReadOnly, ""},

		{"POST", HTTP{Method: "POST", URL: "https://lab.invalid/api/users", Body: `{"a":1}`}, Mutating, "POST changes state"},
		{"POST without a body", HTTP{Method: "POST", URL: "https://lab.invalid/api/login"}, Mutating, "POST changes state"},
		{"PUT", HTTP{Method: "put", URL: "https://lab.invalid/api/users/1"}, Mutating, "PUT changes state"},
		{"PATCH", HTTP{Method: "PATCH", URL: "https://lab.invalid/api/users/1"}, Mutating, "PATCH changes state"},
		{"a method the reader does not know", HTTP{Method: "PROPFIND", URL: "https://lab.invalid/"}, Mutating, "not a read-only method"},
		{"TRACE", HTTP{Method: "TRACE", URL: "https://lab.invalid/"}, Mutating, "not a read-only method"},
		{"a body on GET", HTTP{Method: "GET", URL: "https://lab.invalid/api", Body: "a=1"}, Mutating, "sends a body with GET"},
		{"a blank body on GET is no body", HTTP{Method: "GET", URL: "https://lab.invalid/api", Body: "  \n"}, ReadOnly, ""},

		{"DELETE", HTTP{Method: "DELETE", URL: "https://lab.invalid/api/users/1"}, Intrusive, "DELETE removes data"},
		{"override header on a POST", HTTP{Method: "POST", URL: "https://lab.invalid/api/users/1", Headers: `{"X-HTTP-Method-Override":"DELETE"}`}, Intrusive, "method-override header"},
		{"override header on a GET", HTTP{Method: "GET", URL: "https://lab.invalid/api/users/1", Headers: "x-http-method: PUT"}, Intrusive, "method-override header"},
		{"another override header", HTTP{Method: "POST", URL: "https://lab.invalid/", Headers: "X-Method-Override: PATCH"}, Intrusive, "method-override header"},
		{"_method in the query", HTTP{Method: "GET", URL: "https://lab.invalid/users/1?_method=DELETE"}, Intrusive, "_method field"},
		{"_method in the body", HTTP{Method: "POST", URL: "https://lab.invalid/users/1", Body: "_method=put&name=x"}, Intrusive, "_method field"},
		// A destructive action named in the URL: the method says read, the name
		// says otherwise, so an operator is asked; with a state-changing method
		// both say it, and it is intrusive.
		{"a destructive path word on GET", HTTP{Method: "GET", URL: "https://lab.invalid/admin/users/7/delete"}, Mutating, `"delete"`},
		{"percent-encoded", HTTP{Method: "GET", URL: "https://lab.invalid/api/%64elete/3"}, Mutating, `"delete"`},
		{"an action field", HTTP{Method: "GET", URL: "https://lab.invalid/admin.php?action=purge&id=3"}, Mutating, `"purge"`},
		{"a destructive field name", HTTP{Method: "HEAD", URL: "https://lab.invalid/admin?delete=3"}, Mutating, `"delete"`},
		{"camel case", HTTP{Method: "POST", URL: "https://lab.invalid/api/resetPassword"}, Intrusive, `"reset"`},
		{"snake case", HTTP{Method: "PUT", URL: "https://lab.invalid/api/drop_table"}, Intrusive, `"drop"`},
		// The host is not the action.
		{"a destructive word in the host only", HTTP{Method: "GET", URL: "https://reset.lab.invalid/status"}, ReadOnly, ""},
		// A word that merely contains one is not it.
		{"a word that contains one", HTTP{Method: "GET", URL: "https://lab.invalid/cleared/dropdown/resettlement"}, ReadOnly, ""},
	}
	for _, c := range cases {
		got, why := c.req.Classify()
		if got != c.want {
			t.Errorf("%s: class = %v, want %v (%q)", c.name, got, c.want, why)
			continue
		}
		if (c.want == ReadOnly) != (why == "") {
			t.Errorf("%s: a reason is given exactly when the request is held, got %q", c.name, why)
		}
		if c.why != "" && !strings.Contains(why, c.why) {
			t.Errorf("%s: reason %q lacks %q", c.name, why, c.why)
		}
	}
}

func TestSafeMethodAndNames(t *testing.T) {
	for _, m := range []string{"GET", "HEAD", "OPTIONS"} {
		if !SafeMethod(m) {
			t.Errorf("%s is a read-only method", m)
		}
	}
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE", "TRACE", "CONNECT", "", "get"} {
		if SafeMethod(m) {
			t.Errorf("%q must not count as a read-only method", m)
		}
	}
	// The names are the typed layer's (capability.Effect), so one audit trail
	// and one approvals panel read both.
	if ReadOnly.String() != "read-only" || Mutating.String() != "mutating" || Intrusive.String() != "intrusive" {
		t.Errorf("class names: %q %q %q", ReadOnly, Mutating, Intrusive)
	}
	if Max(ReadOnly, Mutating) != Mutating || Max(Intrusive, Mutating) != Intrusive || Max(ReadOnly, ReadOnly) != ReadOnly {
		t.Error("Max does not return the more severe class")
	}
}

func TestBrowserCommandClassification(t *testing.T) {
	readOnly := []string{"launch", "goto", "new_tab", "discover_client_routes", "snapshot", "scroll", "screenshot", "get_html",
		"get_cookies", "get_url", "wait", "iframe", "main_frame", "extract_links", "switch_tab", "set_cookie", "save_session",
		"load_session", "list_sessions", "close", " GOTO ", ""}
	for _, cmd := range readOnly {
		if class, action, why := BrowserCommand(cmd, "https://lab.invalid/app"); class != ReadOnly || action != "" || why != "" {
			t.Errorf("%q: %v %q %q, want read-only", cmd, class, action, why)
		}
	}
	held := map[string]string{
		"click": BrowserInteract, "type": BrowserInteract, "submit": BrowserInteract, "select": BrowserInteract, "fill_form": BrowserInteract,
		"execute_js": BrowserScript, "verify_xss": BrowserProbe, "verify_path_template_xss": BrowserProbe,
	}
	for cmd, want := range held {
		class, action, why := BrowserCommand(cmd, "")
		if class != Mutating || action != want || why == "" {
			t.Errorf("%q: %v %q %q, want mutating in group %q", cmd, class, action, why, want)
		}
	}
	// A document written in the call itself is the call's own script.
	for _, u := range []string{"data:text/html,<form></form>", " DATA:text/html;base64,AAAA"} {
		if class, action, _ := BrowserCommand("goto", u); class != Mutating || action != BrowserScript {
			t.Errorf("goto %q: %v %q, want mutating script", u, class, action)
		}
	}
	if class, _, _ := BrowserCommand("goto", "about:blank"); class != ReadOnly {
		t.Errorf("goto about:blank: %v", class)
	}
	// A command the table does not know is held, under its own name.
	if class, action, why := BrowserCommand("drag_and_drop", ""); class != Mutating || action != "drag_and_drop" || why == "" {
		t.Errorf("unknown command: %v %q %q", class, action, why)
	}
}

// The action word is returned only when the class turned on it: it becomes part
// of what one approval covers.
func TestClassifyActionNamesTheDestructiveWord(t *testing.T) {
	cases := []struct {
		req    HTTP
		class  Class
		action string
	}{
		{HTTP{Method: "GET", URL: "https://lab.invalid/users/7/delete"}, Mutating, "delete"},
		{HTTP{Method: "POST", URL: "https://lab.invalid/users/7/remove"}, Intrusive, "remove"},
		{HTTP{Method: "POST", URL: "https://lab.invalid/users"}, Mutating, ""},
		{HTTP{Method: "DELETE", URL: "https://lab.invalid/users/7/delete"}, Intrusive, ""},
		{HTTP{Method: "GET", URL: "https://lab.invalid/users/7"}, ReadOnly, ""},
	}
	for _, c := range cases {
		class, _, action := c.req.ClassifyAction()
		if class != c.class || action != c.action {
			t.Errorf("%s %s: %v %q, want %v %q", c.req.Method, c.req.URL, class, action, c.class, c.action)
		}
	}
}
