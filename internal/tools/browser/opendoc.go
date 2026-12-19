package browser

import (
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"

	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// openDocumentTimeout bounds each question OpenDocumentURLs asks the browser.
const openDocumentTimeout = 5 * time.Second

// OpenDocumentURLs returns the address of the document the scan's browser tools
// act on now: the page of the current tab, as the target and the browser's
// navigation history report it (see committedPageURLs), or, after an "iframe"
// command, the document of the frame it switched into.
//
// open is false when the scan has no browser page, and then there is nothing to
// act on. When open is true and urls is empty the address could not be read (the
// browser did not answer, or the frame is gone or lives in another process): the
// caller decides what an unknown document means.
//
// The addresses come from the browser, not from the page's script, so a page
// cannot misreport them. A page can still navigate itself right after they are
// read.
func OpenDocumentURLs(ctxID string) (urls []string, open bool) {
	browserStoresMu.RLock()
	s := browserStores[ctxID]
	browserStoresMu.RUnlock()
	if s == nil {
		return nil, false
	}
	s.mu.Lock()
	p, tab := s.page, s.currentTab
	s.mu.Unlock()
	if p == nil {
		return nil, false
	}
	if strings.HasPrefix(tab, "iframe_") {
		if u := frameDocumentURL(p); u != "" {
			return []string{u}, true
		}
		return nil, true
	}
	for _, u := range committedPageURLs(p.Timeout(openDocumentTimeout)) {
		if strings.TrimSpace(u) != "" {
			urls = append(urls, u)
		}
	}
	return urls, true
}

// frameDocumentURL returns the address of the document in the frame p stands
// for, from the frame tree of its page, or "" when the tree does not hold it.
func frameDocumentURL(p *rod.Page) string {
	if p.FrameID == "" {
		return ""
	}
	res, err := (proto.PageGetFrameTree{}).Call(p.Timeout(openDocumentTimeout))
	if err != nil || res == nil {
		return ""
	}
	return frameURLIn(res.FrameTree, p.FrameID)
}

func frameURLIn(tree *proto.PageFrameTree, id proto.PageFrameID) string {
	if tree == nil {
		return ""
	}
	if tree.Frame != nil && tree.Frame.ID == id {
		return tree.Frame.URL
	}
	for _, child := range tree.ChildFrames {
		if u := frameURLIn(child, id); u != "" {
			return u
		}
	}
	return ""
}

// bindDocumentGuard records a registry's document guard (see
// tools.DocumentGuard) on the scan's browser store, under the same lock rules as
// the dial guard. A nil guard leaves the store unchanged.
func bindDocumentGuard(ctxID string, guard tools.DocumentGuard) {
	if guard == nil {
		return
	}
	s := getBrowserStoreByID(ctxID)
	s.mu.Lock()
	s.docGuard = guard
	s.mu.Unlock()
}

// documentGuardFor returns the document guard bound to the scan's browser
// store, or nil.
func documentGuardFor(ctxID string) tools.DocumentGuard {
	browserStoresMu.RLock()
	s := browserStores[ctxID]
	browserStoresMu.RUnlock()
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.docGuard
}

// openDocumentRefusal reports why tool may not work on the document the scan's
// browser has open now, or nil when it may: when the scan has no document guard,
// when no page is open, and when the guard accepts every address the open
// document has. A tool that opens a URL and then works on the page it finds
// calls this between the two, because the page it finds need not be the page it
// asked for.
func openDocumentRefusal(ctxID, tool string) error {
	guard := documentGuardFor(ctxID)
	if guard == nil {
		return nil
	}
	urls, open := OpenDocumentURLs(ctxID)
	if !open {
		return nil
	}
	if len(urls) == 0 {
		return guard(tool, "") // the address could not be read: the guard decides
	}
	for _, u := range urls {
		if err := guard(tool, u); err != nil {
			return err
		}
	}
	return nil
}

// toolURLRefusal reports why tool may not open rawURL by itself (a URL the tool
// derived, which no call named), or nil when it may or the scan has no document
// guard.
func toolURLRefusal(ctxID, tool, rawURL string) error {
	if guard := documentGuardFor(ctxID); guard != nil {
		return guard(tool, rawURL)
	}
	return nil
}
