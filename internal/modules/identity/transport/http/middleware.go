package http

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"gatebeam/internal/modules/identity/application/auth"
	"github.com/labstack/echo/v5"
	"strings"
)

func requestID() string {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "unavailable"
	}
	return hex.EncodeToString(b[:])
}
func restError(c *echo.Context, status int, code, message string) error {
	return c.JSON(status, map[string]string{"code": code, "message": message, "request_id": c.Response().Header().Get("X-Request-ID")})
}

type writeAuthenticator interface {
	AuthenticateWrite(context.Context, string, string) (auth.Actor, error)
	AuthenticateToken(context.Context, string) (auth.Actor, error)
}

type verifiedWriteKey struct{}

// verifiedWrite is the outcome of the single credential check a write gets
// before admission.
type verifiedWrite struct {
	cookie string
	actor  auth.Actor
	err    error
}

// verifyWrite checks a write's credential under the session/CSRF/Bearer rules
// and keeps the outcome on the request, so the handler's own check reuses it
// instead of verifying again.
func verifyWrite(c *echo.Context, s Service, cookie string) error {
	a, err := authenticateRequest(c, s, cookie, true)
	c.SetRequest(c.Request().WithContext(context.WithValue(c.Request().Context(), verifiedWriteKey{}, verifiedWrite{cookie: cookie, actor: a, err: err})))
	return err
}

func authenticateRequest(c *echo.Context, s Service, cookie string, write bool) (auth.Actor, error) {
	if v, ok := c.Request().Context().Value(verifiedWriteKey{}).(verifiedWrite); ok && write && v.cookie == cookie {
		return v.actor, v.err
	}
	header := c.Request().Header.Get("Authorization")
	v, e := c.Request().Cookie(cookie)
	if header != "" {
		if e == nil && v.Value != "" {
			return auth.Actor{}, auth.ErrDenied
		}
		a, ok := s.(writeAuthenticator)
		if !ok || !strings.HasPrefix(header, "Bearer ") || strings.Contains(strings.TrimPrefix(header, "Bearer "), " ") {
			return auth.Actor{}, auth.ErrDenied
		}
		return a.AuthenticateToken(c.Request().Context(), strings.TrimPrefix(header, "Bearer "))
	}
	if e != nil {
		return auth.Actor{}, auth.ErrDenied
	}
	if write {
		a, ok := s.(writeAuthenticator)
		if !ok {
			return auth.Actor{}, auth.ErrDenied
		}
		return a.AuthenticateWrite(c.Request().Context(), v.Value, c.Request().Header.Get("X-CSRF-Token"))
	}
	return s.Authenticate(c.Request().Context(), v.Value)
}

// AuthenticateRequest preserves the same session/CSRF/Bearer rules for composed resources.
func AuthenticateRequest(c *echo.Context, s Service, cookie string, write bool) (auth.Actor, error) {
	return authenticateRequest(c, s, cookie, write)
}
