package http

import (
	"sync"

	"github.com/labstack/echo/v5"
)

// resultReadSlots is how many result reads, GET /log-queries/:id and GET
// /log-queries/:id/download together, one resultReadAdmission lets run at
// once.
const resultReadSlots = 2

// accountResultReadSlots is how many of those result reads one account may
// run at once, over all of its sessions and API tokens.
const accountResultReadSlots = 1

// resultReadAdmission counts the result reads that run at once, in total and
// per account.
type resultReadAdmission struct {
	mu       sync.Mutex
	running  int
	accounts map[string]int
}

func newResultReadAdmission() *resultReadAdmission {
	return &resultReadAdmission{accounts: map[string]int{}}
}

// admit takes a slot for a result read of the account userID without
// waiting. It reports false, and takes nothing, when resultReadSlots reads or
// accountResultReadSlots reads of that account already run. Calling release
// returns the slot.
func (r *resultReadAdmission) admit(userID string) (release func(), ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.running >= resultReadSlots || r.accounts[userID] >= accountResultReadSlots {
		return nil, false
	}
	r.running++
	r.accounts[userID]++
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.running--
		if r.accounts[userID]--; r.accounts[userID] == 0 {
			delete(r.accounts, userID)
		}
	}, true
}

// refuseBusy answers 503 with code unavailable, message service busy and the
// response's X-Request-ID as request_id.
func refuseBusy(c *echo.Context) error {
	return c.JSON(503, map[string]string{"code": "unavailable", "message": "service busy", "request_id": c.Response().Header().Get("X-Request-ID")})
}
