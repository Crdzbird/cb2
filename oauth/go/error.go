package cb2oauth

import "net/http"

// Error is a refusal. Code is the OAuth error to answer with: invalid_token,
// invalid_scope, invalid_target, invalid_request, insufficient_scope or
// temporarily_unavailable. Reason says which check failed, for the log and
// not for the client.
type Error struct {
	Code   string
	Reason string
	Err    error
}

// Error gives the code and the reason.
func (e *Error) Error() string {
	return e.Code + ": " + e.Reason
}

// Status gives the HTTP status that goes with the code when a service refuses
// a request.
func (e *Error) Status() int {
	switch e.Code {
	case "invalid_token":
		return http.StatusUnauthorized
	case "insufficient_scope":
		return http.StatusForbidden
	case "temporarily_unavailable":
		return http.StatusServiceUnavailable
	}
	return http.StatusBadRequest
}

// Unwrap gives what was behind the refusal, if anything.
func (e *Error) Unwrap() error {
	return e.Err
}

func refuse(reason string) *Error {
	return &Error{Code: "invalid_token", Reason: reason}
}
