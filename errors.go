package authkit

import (
	"errors"
	"fmt"
)

// Code is a stable machine-readable auth error identifier.
// Applications map Code values to their own errcode package.
type Code string

// Codes returned in Error.Code.
const (
	CodeInvalidParam          Code = "invalid_param"
	CodeUnauthorized          Code = "unauthorized"
	CodeForbidden             Code = "forbidden"
	CodeNotFound              Code = "not_found"
	CodeBusy                  Code = "busy"
	CodeAccountLocked         Code = "account_locked"
	CodeCaptchaRequired       Code = "captcha_required"
	CodeCaptchaInvalid        Code = "captcha_invalid"
	CodeBadPassword           Code = "bad_password"
	CodePasswordExpired       Code = "password_expired"
	CodePasswordWeak          Code = "password_weak"
	CodeEmptyPasswordHash     Code = "empty_password_hash"
	CodeUserDisabled          Code = "user_disabled"
	CodeUserNotFound          Code = "user_not_found"
	CodeRefreshInvalid        Code = "refresh_invalid"
	CodeRefreshReuse          Code = "refresh_reuse"
	CodeTokenExpired          Code = "token_expired"
	CodeMFARequired           Code = "mfa_required"
	CodeMFAInvalid            Code = "mfa_invalid"
	CodeMFASetupRequired      Code = "mfa_setup_required"
	CodeWebSignInvalid        Code = "websign_invalid"
	CodeWebSignReplay         Code = "websign_replay"
	CodeFederatedStateInvalid Code = "federated_state_invalid"
	CodeFederatedBindRequired Code = "federated_bind_required"
	CodeFederatedLastMethod   Code = "federated_last_method"
	CodeNotImplemented        Code = "not_implemented"
	CodeInternal              Code = "internal"
)

// Error is an auth-kit error with a stable Code.
type Error struct {
	Code    Code
	Message string
	Cause   error
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	return string(e.Code)
}

func (e *Error) Unwrap() error { return e.Cause }

// Is reports whether target is an *Error with the same Code.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	if !ok || e == nil || t == nil {
		return false
	}
	return e.Code == t.Code
}

// NewError builds an Error with the given code and message.
func NewError(code Code, message string) *Error {
	return &Error{Code: code, Message: message}
}

// WrapError wraps a cause with a stable code.
func WrapError(code Code, message string, cause error) *Error {
	return &Error{Code: code, Message: message, Cause: cause}
}

// AsError returns *Error if err is or wraps one.
func AsError(err error) (*Error, bool) {
	var ae *Error
	if errors.As(err, &ae) {
		return ae, true
	}
	return nil, false
}

// CodeOf returns the Code of err, or CodeInternal if not an authkit.Error.
func CodeOf(err error) Code {
	if err == nil {
		return ""
	}
	if ae, ok := AsError(err); ok {
		return ae.Code
	}
	return CodeInternal
}
