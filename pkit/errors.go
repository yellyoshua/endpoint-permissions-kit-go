package pkit

import "fmt"

// Error is every error pkit returns. Compare it with errors.Is against the
// sentinels below, or read it with errors.As.
type Error struct {
	Code    string
	Message string
	Fields  FieldSet
	Err     error
}

// Sentinels, one per Code: errors.Is(err, pkit.ErrMethodDisabled).
var (
	ErrRoleNotDeclared        = &Error{Code: "ROLE_NOT_DECLARED"}
	ErrDuplicateRegistration  = &Error{Code: "DUPLICATE_REGISTRATION"}
	ErrInvalidDefinition      = &Error{Code: "INVALID_DEFINITION"}
	ErrInvalidInput           = &Error{Code: "INVALID_INPUT"}
	ErrUnknownRole            = &Error{Code: "UNKNOWN_ROLE"}
	ErrUnknownAction          = &Error{Code: "UNKNOWN_ACTION"}
	ErrUnknownPermission      = &Error{Code: "UNKNOWN_PERMISSION"}
	ErrAmbiguousPermission    = &Error{Code: "AMBIGUOUS_PERMISSION"}
	ErrPermissionRoleMismatch = &Error{Code: "PERMISSION_ROLE_MISMATCH"}
	ErrPermissionNotAssigned  = &Error{Code: "PERMISSION_NOT_ASSIGNED"}
	ErrMethodDisabled         = &Error{Code: "METHOD_DISABLED"}
	ErrPropertiesNotAllowed   = &Error{Code: "PROPERTIES_NOT_ALLOWED"}
	ErrHookFailed             = &Error{Code: "HOOK_ERROR"}
	ErrValidation             = &Error{Code: "VALIDATION_ERROR"}
)

func (e *Error) Error() string {
	if e.Message == "" {
		return "pkit: " + e.Code
	}

	return fmt.Sprintf("pkit: %s: %s", e.Code, e.Message)
}

// Is reports whether target is the sentinel of the same Code.
func (e *Error) Is(target error) bool {
	sentinel, ok := target.(*Error)

	return ok && sentinel.Message == "" && sentinel.Code == e.Code
}

func (e *Error) Unwrap() error {
	return e.Err
}

func fail(sentinel *Error, format string, args ...any) *Error {
	return &Error{Code: sentinel.Code, Message: fmt.Sprintf(format, args...)}
}
