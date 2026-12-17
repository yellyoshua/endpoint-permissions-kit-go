# Using Endpoint Permissions Kit (Go)

```sh
go get github.com/yellyoshua/endpoint-permissions-kit-go
```

```go
import "github.com/yellyoshua/endpoint-permissions-kit-go/pkit"
```

## Registration and startup

Create one `*pkit.Kit` and declare its roles on it. `Kit.Role(name)` returns a `*pkit.Role` handle: registration only accepts handles, so a role that was never declared cannot be registered. Calling `Kit.Role` twice with the same name returns the same handle.

`permissions/kit.go`:

```go
package permissions

import "github.com/yellyoshua/endpoint-permissions-kit-go/pkit"

var (
	Kit = pkit.New(pkit.Config{
		Cropper:        false,
		ReservedFields: pkit.Fields(), // pkit.Fields("id", "updatedAt", "createdAt")
	})

	Admin  = Kit.Role("admin")
	Staff  = Kit.Role("staff")
	Public = Kit.Role("public")
)
```

A handle belongs to the kit that created it: using it on another kit records an `ErrInvalidDefinition`. An invalid role name (empty, `*`, containing `:` or surrounding spaces) also records an `ErrInvalidDefinition`.

Each module exposes a `Register` function. Builders are cached by key: calling `Kit.Module("marketing")` twice returns the same builder.

`marketing/portals/permissions.go`:

```go
package portals

import (
	"example.com/app/permissions"
	"github.com/yellyoshua/endpoint-permissions-kit-go/pkit"
)

func Register(kit *pkit.Kit) {
	portals := kit.Module("marketing").Module("portals")
	all := portals.Name("all")
	updateOnly := portals.Name("update-only")

	all.Role(permissions.Staff).RegisterActions(pkit.Actions{
		pkit.Find: {Enabled: true, Fields: pkit.Fields("id", "name", "assetId")},
	})

	all.Role(permissions.Admin).RegisterActions(pkit.Actions{
		pkit.Find:   {Enabled: true, Fields: pkit.AllFields},
		pkit.Remove: {Enabled: true, Fields: pkit.Fields("id")},
	})

	updateOnly.Role(permissions.Staff).RegisterActions(pkit.Actions{
		pkit.Find:   {Enabled: true, Fields: pkit.Fields("id", "name", "assetId")},
		pkit.Update: {Enabled: true, Fields: pkit.Fields("id", "name", "assetId")},
	})

	all.GrantTo("staff::marketing.dashboard::all").RegisterActions(pkit.Grants{
		pkit.Find: pkit.Fields("id", "name", "assetId"),
	})
}
```

`marketing/dashboard/permissions.go`:

```go
package dashboard

func Register(kit *pkit.Kit) {
	dashboard := kit.Module("marketing").Module("dashboard").Name("all")

	dashboard.Role(permissions.Staff).RegisterActions(pkit.Actions{
		pkit.Find: {Enabled: true, Fields: pkit.AllFields},
	})

	dashboard.Role(permissions.Admin).RegisterActions(pkit.Actions{
		pkit.Find: {Enabled: true, Fields: pkit.AllFields},
	})
}
```

`main.go`:

```go
func main() {
	portals.Register(permissions.Kit)
	dashboard.Register(permissions.Kit)
	account.Register(permissions.Kit)

	if err := permissions.Kit.Check(); err != nil {
		log.Fatal(err)
	}

	// start the server
}
```

Registration never panics. A wrong definition (a duplicate registration, an invalid segment, a grant to an undeclared role) is recorded on the kit. `Kit.Check()` returns every recorded error and runs the cross-checks that need all registrations loaded. Call it once at startup; `Validate` and the views run the same checks if you skip it.

## Validating requests

Validate each endpoint request with the role and permissions of a trusted session. `Validate` returns the data the role may see, or an error.

`orders/handler.go`:

```go
func (h *Handler) FindPortal(w http.ResponseWriter, r *http.Request) {
	session := auth.FromContext(r.Context()) // values must come from a trusted session

	data, err := permissions.Kit.Validate(r.Context(), pkit.Request{
		Action:      "marketing.portals",
		Method:      pkit.Find, // pkit.Find, pkit.Update, pkit.Create, pkit.Remove
		Role:        session.Role, // the role name stored in the session, a string
		Permissions: pkit.Permissions(session.Permissions...), // "staff::marketing.dashboard::all" ([role]::[module]::[name])
		Data: map[string]any{
			"id":      1,
			"name":    "Landing",
			"assetId": "a-7",
		},
		Scope: map[string]any{
			"user": session.User,
		},
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	json.NewEncoder(w).Encode(data)
}
```

`Request.Role` is the role name the session stores, a plain string: `Validate` resolves it against the declared roles and fails with `ErrUnknownRole` when none matches.

`Request.Scope` carries what the permission functions need to know about the caller: the logged-in user, the tenant, anything the hooks check. It is the `context` argument of the JavaScript version, renamed so it does not clash with `context.Context`. It is optional (a nil `Scope` reads as empty), and every hook of the request receives the same map.

`Data` is the decoded request body (`map[string]any`, nested maps and `[]any` included). With `Cropper: true`, fields the permission does not allow are removed from the returned data; with `Cropper: false`, any field outside the permission fails the request.

Errors are `*pkit.Error` values with a `Code`. Use `errors.Is` with the sentinel codes, or `errors.As` for the details:

```go
switch {
case errors.Is(err, pkit.ErrUnknownRole), errors.Is(err, pkit.ErrPermissionNotAssigned), errors.Is(err, pkit.ErrMethodDisabled):
	// 403
case errors.Is(err, pkit.ErrPropertiesNotAllowed):
	var failure *pkit.Error
	errors.As(err, &failure)

	for field := range failure.Fields.All() {
		log.Printf("field not allowed: %s", field)
	}
case errors.Is(err, pkit.ErrInvalidDefinition):
	// the registry is wrong: a bug at startup, not a client error
}
```

When several hooks fail, `Validate` returns them joined with `errors.Join`; each one is wrapped in a `*pkit.Error` with code `ErrHookFailed`.

## Hooks

A hook runs after the permission check and can reject the request by returning an error. It reads the caller from `req.Scope`, the map given to `Validate`. The `context.Context` is the one given to `Validate`: use it for cancellation and deadlines (a database lookup inside the hook), not to pass the user. Hooks attach to a module, to a name, or to a role of a name.

`account/permissions.go`:

```go
func Register(kit *pkit.Kit) {
	account := kit.Module("account")
	logout := account.Module("logout").AssignToAllUsers()
	sessions := account.Module("sessions").AssignToAllUsers()

	logout.Role(permissions.Staff).RegisterActions(pkit.Actions{
		pkit.Create: {Enabled: true, Fields: pkit.Fields()},
	})

	logout.Role(permissions.Admin).RegisterActions(pkit.Actions{
		pkit.Create: {Enabled: true, Fields: pkit.Fields()},
	})

	sessions.Role(permissions.Staff).RegisterActions(pkit.Actions{
		pkit.Find: {Enabled: true, Fields: pkit.Fields("userId")},
	})

	sessions.Role(permissions.Staff).Hook(pkit.Find, checkOwnSessions)
}

func checkOwnSessions(ctx context.Context, req pkit.HookRequest) error {
	user, ok := req.Scope["user"].(auth.User)
	if !ok || req.Data["userId"] != user.ID {
		return errors.New("only your own sessions can be listed")
	}

	return nil
}
```

`pkit.HookRequest` holds the request `Data` (after cropping), the `Scope` given to `Validate` and the stored `Permissions` of the user.

## Permissions every user of a role holds

Routes such as logout or the user's own sessions are open to every user of a role. Register them with `AssignToAllUsers()` instead of `Name(...)`, as in `account/permissions.go` above: the identifier is `[role]::[module]::required`, your application never stores it, and `Validate` adds it for every user whose role registers actions on it.

```go
data, err := permissions.Kit.Validate(ctx, pkit.Request{
	Action:      "account.sessions",
	Method:      pkit.Find,
	Role:        session.Role,
	Permissions: pkit.Permissions(session.Permissions...),
	Data:        map[string]any{"userId": session.User.ID},
	Scope:       map[string]any{"user": session.User},
})
```

A stored name of the same module, such as `staff::account.sessions::all`, replaces `required` for that user. To stop storing existing rows: register `AssignToAllUsers()` next to the old name and copy its hooks, deploy, delete the stored rows, then remove the old name.

`required` names are never stored: a stored `staff::account.sessions::required` row fails with `ErrUnknownPermission`, and the `Permissions` of a hook request hold only the stored identifiers.

`Name("required")` is reserved and records an `ErrInvalidDefinition`: use `AssignToAllUsers()`.

## Permissions reached only through a grant

A name can have grants and no `RegisterActions` for any role. Holders of the source permission reach it; nobody can be assigned it, so `staff::marketing.reports::all` below is `ErrUnknownPermission` when stored and is absent from every view.

```go
reports := kit.Module("marketing").Module("reports").Name("all")

reports.GrantTo("staff::marketing.dashboard::all").RegisterActions(pkit.Grants{
	pkit.Find: pkit.Fields("id", "title", "ownerId"),
})

reports.Hook(pkit.Find, func(ctx context.Context, req pkit.HookRequest) error {
	user, ok := req.Scope["user"].(auth.User)
	if !ok || req.Data["ownerId"] != user.ID {
		return errors.New("only your own reports can be read")
	}

	return nil
})
```

A grant is always enabled and always lists its fields: `pkit.AllFields` in a grant records an `ErrInvalidDefinition`.

A staff user who stores `staff::marketing.dashboard::all` passes `Validate` on `marketing.reports` `pkit.Find` with the fields of the grant, and its hooks run with the stored identifiers.

## Inspecting permissions

### Every assignable permission

`Kit.Named()` returns every assignable identifier with its actions:

```go
named, err := permissions.Kit.Named()
// map[string]pkit.Actions{
//	"staff::marketing.portals::all": {pkit.Find: {Enabled: true, Fields: ...}},
//	...
// }
```

### What a user holds

`Kit.ForUser` takes the session's role name and lists only the identifiers the user has stored, with the methods each one enables. Access received through `required` or a grant appears only in `Validate`.

```go
access, err := permissions.Kit.ForUser(session.Role, pkit.Permissions(session.Permissions...))
// map[string]pkit.MethodAccess{
//	"staff::marketing.dashboard::all": {Find: true, Update: false, Create: false, Remove: false},
// }
```

### Listing the permissions of a role

`Kit.ForRole(role)` takes a role handle and lists every permission registered for a role as a module tree, for example to build an admin screen that assigns permissions. It is the catalog of what can be assigned, not what a user can do: use `Validate` for effective access. Names registered with `AssignToAllUsers()` and names that only have grants are left out: nobody assigns them.

This is the only part of the API that returns slices: the tree keeps the order in which modules and names were registered, so it can be rendered as is.

`admin/roles.go`:

```go
tree, err := permissions.Kit.ForRole(permissions.Staff)
if err != nil {
	return err
}

json.NewEncoder(w).Encode(tree)
```

With the registrations above, `tree` is:

```go
pkit.RoleTree{
	Modules: []pkit.RoleModule{
		{
			Name:       "marketing",
			Identifier: "marketing",
			Actions:    []pkit.RoleAction{},
			Modules: []pkit.RoleModule{
				{
					Name:       "portals",
					Identifier: "portals",
					Actions: []pkit.RoleAction{
						{Name: "all", Identifier: "all", ResourceName: "staff::marketing.portals::all"},
						{Name: "update-only", Identifier: "update-only", ResourceName: "staff::marketing.portals::update-only"},
					},
				},
				{
					Name:       "dashboard",
					Identifier: "dashboard",
					Actions: []pkit.RoleAction{
						{Name: "all", Identifier: "all", ResourceName: "staff::marketing.dashboard::all"},
					},
				},
			},
		},
	},
}
```

Encoded as JSON it has the same shape as before (`name`, `identifier`, `actions`, `modules`; `modules` is omitted on leaf modules).

## Concurrency

Register everything before serving requests. After that, `Validate`, `Named`, `ForUser` and `ForRole` are safe to call from many goroutines. Registering while requests are served is also safe: the next call rebuilds the cross-checked snapshot.
