package http

import "github.com/labstack/echo/v5"

// writeSlots is how many writes each admission budget lets run at once in
// one process.
const writeSlots = 2

// writeAdmission bounds the write handlers that run at once in this process
// with two independent budgets. Writes to the anonymous /auth/* routes, and
// writes to any other route whose credential fails verification, share the
// anonymous budget. Writes whose credential verifies use the authenticated
// budget, so anonymous traffic never refuses an authenticated write.
type writeAdmission struct {
	service            Service
	cookie             string
	anonymousSlots     chan struct{}
	authenticatedSlots chan struct{}
	anonymousRoutes    map[string]bool
}

func newWriteAdmission(s Service, cookie string) *writeAdmission {
	return &writeAdmission{
		service:            s,
		cookie:             cookie,
		anonymousSlots:     make(chan struct{}, writeSlots),
		authenticatedSlots: make(chan struct{}, writeSlots),
		anonymousRoutes:    map[string]bool{},
	}
}

// registerAnonymous adds an identity route that serves clients without a
// credential. Its writes always draw on the anonymous budget, whatever
// credentials they carry.
func (w *writeAdmission) registerAnonymous(e *echo.Echo, path string, h echo.HandlerFunc) {
	r := e.POST(path, h)
	w.anonymousRoutes[r.Method+" "+r.Path] = true
}

// admit picks the budget from the route the request was dispatched to and,
// for any route but the anonymous ones, from verifying its credential first.
// It reports false when that budget is full. A request that matched no route
// (404 or 405) runs no handler, so it takes no slot and is not verified.
func (w *writeAdmission) admit(c *echo.Context) (release func(), ok bool) {
	route := c.RouteInfo()
	if route.Method == "" {
		return func() {}, true
	}
	slots := w.anonymousSlots
	if !w.anonymousRoutes[route.Method+" "+route.Path] && verifyWrite(c, w.service, w.cookie) == nil {
		slots = w.authenticatedSlots
	}
	select {
	case slots <- struct{}{}:
		return func() { <-slots }, true
	default:
		return nil, false
	}
}
