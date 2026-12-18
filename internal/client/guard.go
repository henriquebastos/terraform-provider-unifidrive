package client

import (
	"context"
	"errors"
)

const maxGuardedAuthAttempts = 4

// authRetryError is an internal signal returned by authGuard helpers to tell
// runGuardedMutationWithLimit to refresh the session (relative to seenGen) and
// re-run the entire guarded live-read + precondition/invariant check + write
// attempt under the caller's already-held domain lock.
type authRetryError struct {
	cause   error
	seenGen uint64
}

func (e *authRetryError) Error() string {
	if e == nil || e.cause == nil {
		return "unifidrive: guarded auth retry"
	}
	return e.cause.Error()
}

func (e *authRetryError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

// authGuard exposes pre-execution auth-rejection retry decisions for a single
// attempt inside runGuardedMutation. It never acquires locks and never replays
// a write in place: signaling a retry always unwinds the attempt so the outer
// loop refreshes the session and re-runs the full guarded read-check-write.
type authGuard struct {
	c        *Client
	canRetry bool
}

// sessionGen snapshots the client's current session generation right before a
// guarded pre-execution call.
func (g *authGuard) sessionGen() uint64 {
	return g.c.currentSessionGen()
}

// authRetry checks whether err is a confirmed pre-execution auth rejection
// (HTTP 401 or HTTP 403 ErrCSRF under session auth). When attempts remain, it
// returns an internal retry signal and ok=true; otherwise ok=false so the
// caller can handle or return the error directly.
func (g *authGuard) authRetry(err error, seenGen uint64) (error, bool) {
	if err == nil || !g.canRetry || !g.c.isPreExecAuthRejection(err) {
		return nil, false
	}
	return &authRetryError{cause: err, seenGen: seenGen}, true
}

// csrfRetry is like authRetry but ONLY retries confirmed HTTP 403 ErrCSRF
// rejections under session auth. Used for storage-pool encryption auth where
// an HTTP 401 or non-CSRF 403 indicates a wrong pool password and MUST NOT
// trigger session refresh or retry.
func (g *authGuard) csrfRetry(err error, seenGen uint64) (error, bool) {
	if err == nil || !g.canRetry || !g.c.isPreExecCSRFRejection(err) {
		return nil, false
	}
	return &authRetryError{cause: err, seenGen: seenGen}, true
}

// retryPreExec returns a guarded retry signal if err is a confirmed
// pre-execution auth rejection and attempts remain; otherwise it returns err
// unchanged. Callers pass the seenGen captured at the exact operation boundary.
func (g *authGuard) retryPreExec(err error, seenGen uint64) error {
	if retryErr, ok := g.authRetry(err, seenGen); ok {
		return retryErr
	}
	return err
}

// retryCSRFOnly returns a guarded retry signal ONLY if err is a confirmed
// HTTP 403 ErrCSRF rejection and attempts remain; otherwise it returns err
// unchanged. Callers pass the seenGen captured at the exact operation boundary.
func (g *authGuard) retryCSRFOnly(err error, seenGen uint64) error {
	if retryErr, ok := g.csrfRetry(err, seenGen); ok {
		return retryErr
	}
	return err
}

// runGuardedMutation executes a guarded read-verify-write mutation up to
// maxGuardedAuthAttempts times.
//
// Callers MUST acquire and hold the appropriate domain lock (createDriveMu,
// driveMu(id), or nfsMu) BEFORE calling runGuardedMutation so lock ownership
// remains explicit and lock ordering is never inverted:
//
//	domainMu (createDriveMu | driveMu(id) | nfsMu) -> loginMu -> csrfMu -> c.mu
//
// On a confirmed pre-execution auth rejection signaled via the attempt's
// authGuard, runGuardedMutation refreshes the session via loginIfStale and
// re-runs the entire attempt (including its live read and digest/invariant
// checks). Post-write errors, non-auth errors, and exhausted retries are
// returned directly with zero blind write replays.
func runGuardedMutation[T any](ctx context.Context, c *Client, fn func(g *authGuard) (T, error)) (T, error) {
	return runGuardedMutationWithLimit(ctx, c, maxGuardedAuthAttempts, fn)
}

func runGuardedMutationVoid(ctx context.Context, c *Client, fn func(g *authGuard) error) error {
	_, err := runGuardedMutation(ctx, c, func(g *authGuard) (struct{}, error) {
		return struct{}{}, fn(g)
	})
	return err
}

func runGuardedMutationWithLimit[T any](ctx context.Context, c *Client, maxAttempts int, fn func(g *authGuard) (T, error)) (T, error) {
	var zero T
	for attempt := 0; attempt < maxAttempts; attempt++ {
		g := &authGuard{
			c:        c,
			canRetry: attempt+1 < maxAttempts,
		}
		res, err := fn(g)
		if err == nil {
			return res, nil
		}
		var retry *authRetryError
		if errors.As(err, &retry) {
			if attempt+1 < maxAttempts {
				if loginErr := c.loginIfStale(ctx, retry.seenGen); loginErr != nil {
					return zero, loginErr
				}
				continue
			}
			if retry.cause != nil {
				return zero, retry.cause
			}
			return zero, &Error{
				Kind:    KindAuthFailed,
				Code:    "guarded_auth_retry_exhausted",
				Message: "guarded mutation exhausted auth retry attempts",
			}
		}
		return zero, err
	}
	return zero, &Error{
		Kind:    KindUnavailable,
		Code:    "guarded_retry_exhausted",
		Message: "guarded mutation did not execute within configured attempt budget",
	}
}
