# AGENTS.md

Instructions for coding agents working in this repository. `USAGE.md` is the source of truth for the public API; `README.md` describes the concepts and the error contract.

## Project

`endpoint-permissions-kit-go` is a framework-agnostic endpoint authorization library in pure Go: an explicit `*pkit.Kit` created by the consumer, role handles from `Kit.Role`, one-hop grants, validation hooks and lazy cross-checks of the registry. It is the Go rewrite of the TypeScript `endpoint-permissions-kit`.

- Module `github.com/yellyoshua/endpoint-permissions-kit-go`, package `pkit` in `pkit/`.
- Go 1.23 or newer, standard library only. No runtime dependencies.

## Commands

```sh
gofmt -l .
go vet ./...
go run honnef.co/go/tools/cmd/staticcheck@latest ./...
go test -race ./...
```

## Architecture

```
Kit.Role / Kit.Module ... RegisterActions / GrantTo / Hook      (registration, under Kit.mu)
        │  checked before writing, errors recorded on the Kit
        ▼
registry: modules → names → actions per role, grants, hooks      (kit.go, builders.go)
        │  first Check / Validate / view after a registration
        ▼
snapshot: immutable copy + cross-checks, cached until the next registration   (snapshot.go)
        │
        ├─► Validate: method → identity → access → fields (deny | crop) → hooks   (validate.go, resolve.go, properties.go)
        └─► Named / ForUser / ForRole                                              (views.go, resolve.go)
```

| File | Responsibility |
| --- | --- |
| `pkit/types.go` | Public types: `Method`, `FieldSet`, `Actions`, `Grants`, `PermissionSet`, `Request`, `HookFunc`, `HookRequest`, `MethodAccess`, `RoleTree` |
| `pkit/errors.go` | `*pkit.Error` and its sentinels; `Error.Is` matches by `Code` |
| `pkit/kit.go` | `Kit`, `New`, `Config`, `Role`, `Check`, the registry entries and the snapshot cache behind a `sync.RWMutex` |
| `pkit/builders.go` | `ModuleBuilder`, `NameBuilder`, `RoleBuilder`, `GrantBuilder`, cached by key; each registration is checked before it writes, all or nothing |
| `pkit/identifiers.go` | The `[role]::[module]::[name]` format: build, parse and label checks |
| `pkit/snapshot.go` | Copies the registry and runs the cross-checks that need every registration loaded |
| `pkit/resolve.go` | Identity checks (stored identifiers plus `required` names) and access resolution (direct name or union of grants), shared by `Validate` and the views |
| `pkit/properties.go` | Walks `Data` (`map[string]any`, `[]any`) and denies or crops the paths outside the permission |
| `pkit/validate.go` | `Validate`: the order of the checks and the hooks |
| `pkit/views.go` | `Named`, `ForUser`, `ForRole` |
| `pkit/*_test.go` | Black-box tests (`package pkit_test`): `pkit_test.go` (USAGE example and core), `security_test.go`, `validate_extra_test.go`, `registry_extra_test.go` |

Validation order, which tests pin: method, role, each stored identifier (format, role, assignable, ambiguity), module, name resolution, method enabled, fields, hooks (module, name, role).

## Conventions

- `gofmt` formatting, lowercase file names, Go naming.
- No prose comments in code; doc comments only on exported identifiers.
- The public API takes no slices: lists go through variadic constructors (`pkit.Fields`, `pkit.Permissions`) that return opaque types. The only slices in the API are the `ForRole` output.
- Roles are `*pkit.Role` handles for registration and `ForRole`; `Validate` and `ForUser` take the role name the session stores, a `string`.
- The caller data hooks need travels in `Request.Scope`; `context.Context` is only for cancellation and deadlines.
- Registration never panics: errors are recorded on the kit and returned by `Check`, the views and `Validate` (wrapped in `ErrValidation`).
- Go maps have no order: anything whose order reaches output or error messages keeps an order slice next to the map.
- The snapshot is an immutable copy: `Validate` and the views never read the live registry.
- Every behavior change requires a test that fails without it. Update `USAGE.md`, `README.md` and `CHANGELOG.md` when public behavior changes.

## Error contract

`Validate` returns the allowed data or an `*pkit.Error` (several hook failures joined with `errors.Join`). `Validate` is the trust boundary: it checks the method, the role, the assigned identifiers and the shape of `Data`. Declared property paths are checked at registration, so nothing re-validates them per request.

## Skills and agents

Definitions live in `.agents/` (read natively by Codex and other agents that follow the `.agents/skills` convention); `.claude/skills` and `.claude/agents` link to them so Claude Code lists them as `/` commands and subagents. When a request matches a skill, find it by name in `.agents/skills/<name>/SKILL.md` and follow it.

| Name | Kind | Use it to |
| --- | --- | --- |
| `endpoint-permissions-kit-release` | skill | Cut the next version end to end: review the commits since the last tag and the staged, unstaged and untracked changes, decide MAJOR, MINOR or PATCH, update `CHANGELOG.md` and every file the version needs, run the checks, commit and create the annotated `vX.Y.Z` tag. Never pushes. Invoke it as `/endpoint-permissions-kit-release`, or ask for "the endpoint-permissions-kit-release skill". |
| `endpoint-permissions-kit-release` | agent | Run that skill as a subagent with its limits: no push, no moved tags, no secrets staged, stop on a failed check. |

## Do not

- Push, publish a release or add CI workflows unless asked.
- Move or delete a tag that may have been pushed: the Go proxy caches it forever.
- Add framework adapters, database access or route discovery.
