# Endpoint Permissions Kit (Go)

Framework-agnostic endpoint authorization for Go: a `*pkit.Kit` your application creates, role handles, one-hop grants and validation hooks. Pure Go, standard library only.

## Features

- Permissions identified as `[role]::[module]::[name]` strings that your application persists and passes back per request; the request itself carries only the role, the module and the method.
- Per-method (`pkit.Find`, `pkit.Update`, `pkit.Create`, `pkit.Remove`) definitions with allowed fields, nested paths (`"unicorn.name"`), per-segment wildcards (`"unicorn.*"`), or `pkit.AllFields`.
- One request shape for every method: `Data` and `Scope` in, the allowed data or an error out.
- One-hop grants: holders of one permission receive a declared subset of actions on another.
- Hooks at module, name and role scope, with the caller's `Scope` and the request `context.Context`.
- Implicit assignments: `AssignToAllUsers()` registers the `required` name of a module, held by every user of the roles that register actions on it, so routes such as logout need no stored row.
- The keys of `Data` are checked against the permission: denied by default, or cropped with `Config{Cropper: true}`.
- Read-only views (`Named`, `ForUser`, `ForRole`) for admin screens.
- Roles are handles: `Kit.Role("staff")` returns the `*pkit.Role` every registration takes, so an undeclared role cannot be registered.
- No global state and safe for concurrent use.

## Install

```sh
go get github.com/yellyoshua/endpoint-permissions-kit-go
```

## Quick start

```go
kit := pkit.New(pkit.Config{})
staff := kit.Role("staff")

kit.Module("inventory").Module("items").Name("all").Role(staff).RegisterActions(pkit.Actions{
	pkit.Find:   {Enabled: true, Fields: pkit.Fields("id", "name", "stock")},
	pkit.Update: {Enabled: true, Fields: pkit.Fields("name", "stock")},
})

if err := kit.Check(); err != nil {
	log.Fatal(err)
}

data, err := kit.Validate(ctx, pkit.Request{
	Action:      "inventory.items",
	Method:      pkit.Find,
	Role:        "staff",
	Permissions: pkit.Permissions("staff::inventory.items::all"),
	Data:        map[string]any{"id": 1, "name": "Wrench"},
})
```

`data` is the request data and `err` is nil: `id` and `name` are allowed for `staff::inventory.items::all`. Sending `cost` instead returns a `*pkit.Error` with code `PROPERTIES_NOT_ALLOWED` listing it. `Role` and `Permissions` come from your session and your stored assignments, never from the request body or query string. The request does not name a permission name: `all` is resolved from the assignment that starts with `staff::inventory.items::`.

See [USAGE.md](USAGE.md) for a full application layout.

## Concepts

- **Role catalog.** `Kit.Role(name)` declares a role and returns its handle; calling it again returns the same handle. There is no implicit role: every registration takes a handle, and `Validate` and `ForUser` take the role name the session stores.
- **Identifier.** A permission is `[role]::[module]::[name]`, for example `staff::marketing.portals::update-only`. The module is a dot-joined path built with chained `.Module(segment)` calls, the name labels a set of actions on that module, and the role is part of the key so stored rows can be audited. A request carries `Role`, `Action` and `Method`; the name is resolved from the assignment that starts with `role::module::`.
- **Definition vs assignment vs grant.** A definition (`.Name("all").Role(admin).RegisterActions(...)`) declares what `admin::marketing.portals::all` allows; it assigns nothing. An assignment is the identifier stored among a user's permissions by your application. A grant (`.Name("all").GrantTo("admin::marketing.dashboard::all").RegisterActions(...)`) gives holders of the dashboard permission the declared actions on portals. A name may have only grants: it is reachable through its grant sources but never assignable, so storing its identifier is `UNKNOWN_PERMISSION` and no view lists it.
- **One-hop grants.** Access received through a grant never counts as an assignment that activates another grant. Cycles between different names are allowed; only self-reference is rejected.
- **Data properties.** The keys of `Data` (`map[string]any`, with nested `map[string]any` and `[]any`) are walked and compared path by path with the permission. A declared property matches the exact leaf path: `"unicorn"` allows `unicorn` only when it is an empty map or slice, and `"unicorn.name"` is what allows `{"unicorn": {"name": "x"}}`. Each `*` stands for exactly one segment and never the first one. Slice elements share their container's path, so `treasures[0].id` is compared as `treasures.id`. Any other value (a struct, a `map[string]string`) is a leaf.
- **Deny or crop.** With `Cropper: false` any path outside the permission denies the request, and `Error.Fields` lists the index-free paths. With `Cropper: true` nothing is denied: the allowed part of `Data` is copied out, slices are compacted and the containers the crop emptied are pruned. Containers that arrived empty and are allowed stay. The `Data` you pass is never mutated.
- **Reserved fields.** `Config{ReservedFields: pkit.Fields("id", "meta.version")}` adds paths that every permission with a field list allows, in both modes.
- **Direct assignment precedence.** If the user holds a name of the requested module directly, that definition decides completely, even when a grant to the same target would be wider. Only when no name of the module is assigned are the applicable grants combined, and their fields are unioned.
- **Implicit assignment.** `AssignToAllUsers()` returns the builder of the reserved name `required`. Every user whose role registers actions on it holds `[role]::[module]::required` without storing it. A stored name of the same module replaces it for that user. `.Name("required")` records `INVALID_DEFINITION` and a stored `::required` row is rejected with `UNKNOWN_PERMISSION`.
- **One name per module.** A user holds at most one name of a given `role::module`, and at most one name of a module is reachable by grant. Two of either is `AMBIGUOUS_PERMISSION`.

## Error contract

Every error is a `*pkit.Error` with a `Code`. Compare it with `errors.Is(err, pkit.ErrMethodDisabled)`, or read `Message`, `Fields` and the wrapped cause with `errors.As`.

| Sentinel | Code | Meaning |
| --- | --- | --- |
| `ErrInvalidInput` | `INVALID_INPUT` | Unknown method; malformed identifier |
| `ErrUnknownRole` | `UNKNOWN_ROLE` | Role outside the catalog |
| `ErrUnknownAction` | `UNKNOWN_ACTION` | Module not registered |
| `ErrUnknownPermission` | `UNKNOWN_PERMISSION` | An assigned identifier is not assignable |
| `ErrAmbiguousPermission` | `AMBIGUOUS_PERMISSION` | Two names of one `role::module` are assigned, or two names of one module are reachable by grant |
| `ErrPermissionRoleMismatch` | `PERMISSION_ROLE_MISMATCH` | An assigned identifier carries a role different from the authenticated one |
| `ErrPermissionNotAssigned` | `PERMISSION_NOT_ASSIGNED` | No assignment, `required` name or active grant for the module |
| `ErrMethodDisabled` | `METHOD_DISABLED` | Method absent or disabled on the definition, or not granted |
| `ErrPropertiesNotAllowed` | `PROPERTIES_NOT_ALLOWED` | Paths of `Data` outside the allowed fields, listed in `Fields`. Never returned with `Cropper` on |
| `ErrHookFailed` | `HOOK_ERROR` | One per failed hook, joined with `errors.Join`; wraps the hook's error |
| `ErrValidation` | `VALIDATION_ERROR` | The registry has invalid definitions (wraps them), or `Data` nests deeper than 1000 levels, or contains a cycle with `Cropper` on |
| `ErrInvalidDefinition` | `INVALID_DEFINITION` | A registration or cross-check is wrong |
| `ErrDuplicateRegistration` | `DUPLICATE_REGISTRATION` | The same role or grant registered twice on a name |
| `ErrRoleNotDeclared` | `ROLE_NOT_DECLARED` | A grant names a role that was never declared |

Registration never panics: errors are recorded on the kit and returned by `Kit.Check()`, by the views, and by `Validate` wrapped in `ErrValidation`.

## Layout

| Location | Responsibility |
| --- | --- |
| `pkit/types.go` | Public types: methods, `FieldSet`, `Actions`, `Grants`, `PermissionSet`, requests, hooks and views |
| `pkit/errors.go` | `*pkit.Error` and its sentinels |
| `pkit/kit.go` | `Kit`, `New`, `Role`, `Check` and the registry |
| `pkit/builders.go` | Module, name, role and grant builders; checks each registration before writing |
| `pkit/identifiers.go` | The `[role]::[module]::[name]` format |
| `pkit/snapshot.go` | Immutable copy of the registry and the cross-checks that need every registration loaded; rebuilt after the next registration |
| `pkit/resolve.go` | Identity checks and access resolution, shared by `Validate` and the views |
| `pkit/properties.go` | Walks `Data`, denies or crops the paths outside the permission |
| `pkit/validate.go` | `Validate` and the hooks |
| `pkit/views.go` | `Named`, `ForUser`, `ForRole` |

## Scope limits

- No framework adapters: call `Validate` from your own handlers or middleware.
- No database access: your application loads assignments from a trusted source and passes them in.
- No route discovery: the route decides which module and method it protects.
- No session management: `Role`, `Permissions` and `Scope` come from your authenticated session.

## Development

```sh
go vet ./...
go test -race ./...
```

## Releasing

Versions are git tags (`vX.Y.Z`); there is nothing to upload. The `endpoint-permissions-kit-release` skill turns your pending work into the next version: it reads the changes, decides MAJOR, MINOR or PATCH, updates `CHANGELOG.md`, runs the checks, commits and creates the tag.

In Claude Code:

```text
/endpoint-permissions-kit-release release today
```

In any other agent (Codex, Gemini, Antigravity, Grok, ...):

```text
Run the endpoint-permissions-kit-release skill: release today.
```

The tag stays local. The agent ends with the new version, why it chose that bump, and the commands to publish it:

```sh
git push origin main
git push origin v0.1.1
```

A pushed tag is never moved: fix a bad release with the next version.

## Documentation

- [USAGE.md](USAGE.md): registration, grants, request validation, hooks, errors and views.
- [AGENTS.md](AGENTS.md): architecture, conventions and the skills available to coding agents.
- [CONTRIBUTING.md](CONTRIBUTING.md): setup, conventions and test requirements.
- [SECURITY.md](SECURITY.md): how to report a vulnerability.

## License

[Apache-2.0](LICENSE)
