package pkit

import (
	"context"
	"errors"
	"strings"
)

// Validate checks one request against the permissions of the caller. It
// returns the data the caller may send (cropped when Config.Cropper is set)
// or an *Error. Hooks run after the permission check, in registration order:
// module, name, then role hooks. When several hooks fail, their errors are
// joined.
func (k *Kit) Validate(ctx context.Context, req Request) (map[string]any, error) {
	snap, err := k.snapshot()
	if err != nil {
		return nil, &Error{Code: ErrValidation.Code, Message: "registry has invalid definitions", Err: err}
	}

	data, hooks, err := prepare(snap, req)
	if err != nil {
		return nil, err
	}

	scope := req.Scope
	if scope == nil {
		scope = map[string]any{}
	}

	hookReq := HookRequest{Data: data, Scope: scope, Permissions: req.Permissions}

	var failures []error

	for _, hook := range hooks {
		if err := hook(ctx, hookReq); err != nil {
			failures = append(failures, &Error{Code: ErrHookFailed.Code, Message: err.Error(), Err: err})
		}
	}

	if len(failures) > 0 {
		return nil, errors.Join(failures...)
	}

	return data, nil
}

func prepare(snap *snapshot, req Request) (map[string]any, []HookFunc, error) {
	if !req.Method.valid() {
		return nil, nil, fail(ErrInvalidInput, "method must be one of find, update, create, remove")
	}

	data := req.Data
	if data == nil {
		data = map[string]any{}
	}

	who, err := checkIdentity(snap, req.Role, req.Permissions)
	if err != nil {
		return nil, nil, err
	}

	granted, err := resolveAccess(snap, req.Role, req.Action, req.Method, who)
	if err != nil {
		return nil, nil, err
	}

	var hooks []HookFunc
	hooks = append(hooks, snap.modules[req.Action].hooks[req.Method]...)
	hooks = append(hooks, granted.entry.hooks[req.Method]...)
	hooks = append(hooks, granted.entry.roleHooks[req.Role][req.Method]...)

	if granted.all {
		return data, hooks, nil
	}

	if snap.cropper {
		cropped, err := crop(data, granted.fields, snap.reserved)
		if err != nil {
			return nil, nil, &Error{Code: ErrValidation.Code, Message: "permission could not be validated", Err: err}
		}

		return cropped, hooks, nil
	}

	denied, err := deny(data, granted.fields, snap.reserved)
	if err != nil {
		return nil, nil, &Error{Code: ErrValidation.Code, Message: "permission could not be validated", Err: err}
	}

	if len(denied) > 0 {
		return nil, nil, &Error{Code: ErrPropertiesNotAllowed.Code, Message: "fields not allowed: " + strings.Join(denied, ", "), Fields: FieldSet{paths: denied}}
	}

	return data, hooks, nil
}
