# Contributing

Thanks for taking the time to contribute to Endpoint Permissions Kit.

## Requirements

- Go 1.23 or newer.
- Git.

## Setup

```sh
git clone https://github.com/yellyoshua/endpoint-permissions-kit-go.git
cd endpoint-permissions-kit-go
```

## Commands

| Command | What it does |
| --- | --- |
| `gofmt -l .` | Lists files that are not formatted |
| `go vet ./...` | Static checks of the standard toolchain |
| `go test -race ./...` | Runs every test with the race detector |

Run all three before opening a pull request.

## Conventions

- Code is formatted with `gofmt`. File names are lowercase.
- No prose comments in code: only doc comments on exported identifiers. Explain behavior in `USAGE.md` or the README instead.
- Every exported name of package `pkit` is part of the API; renaming one is a breaking change and needs a changelog entry.
- The public API takes no slices: lists are built with variadic constructors (`pkit.Fields`, `pkit.Permissions`). The only slices returned are those of `ForRole`.
- Registration never panics: it records an `*pkit.Error` on the kit.
- Tests live in `pkit/*_test.go`. Every behavior change requires a test that fails without the change.
- No dependencies outside the standard library without a written justification in the pull request.

## Pull requests

1. Create a branch from `main`.
2. Make the change with its test.
3. Update `USAGE.md`, `README.md` and `CHANGELOG.md` when the public behavior changes.
4. Open the pull request against `main` with a short description of the problem and the change.

## Reporting bugs

Open an issue at https://github.com/yellyoshua/endpoint-permissions-kit-go/issues with a minimal reproduction. For security vulnerabilities, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
