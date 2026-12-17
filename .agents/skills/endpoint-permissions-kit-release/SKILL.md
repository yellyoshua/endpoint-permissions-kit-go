---
name: endpoint-permissions-kit-release
description: Release endpoint-permissions-kit-go. Cuts the next version of the Go module. Reviews the commits since the last tag plus the staged, unstaged and untracked changes, decides MAJOR, MINOR or PATCH, updates CHANGELOG.md (and go.mod, imports and docs when the major version changes), runs the checks, commits and creates the next annotated vX.Y.Z tag. Never pushes. Use when asked to release, version, bump or tag endpoint-permissions-kit-go, or when invoked as /endpoint-permissions-kit-release.
---

# Endpoint Permissions Kit Release

Run the whole procedure without asking for confirmation between steps: read the changes, decide the version, edit every file it needs, run the checks, commit and tag. Only the stop conditions below interrupt it. Any text given with the invocation (for example "release today") is extra context for the CHANGELOG entry and the decision, not a replacement for reading the changes.

A Go module version is a git tag `vX.Y.Z`. There is no version field in `go.mod` and nothing to upload: the Go proxy reads the tag the first time someone requests it. A tag the proxy has seen is cached forever, so a published tag is never moved or deleted; fix a bad release with a new version (and `retract` in `go.mod` when needed).

Follow the steps in order. Stop and report at the first failed check instead of working around it.

## 1. Read the state

```sh
git status --short
git branch --show-current
git describe --tags --abbrev=0 --match 'v*' 2>/dev/null   # last tag, empty when none
git fetch --tags --quiet 2>/dev/null || true
```

- Not on `main`: stop and ask whether to release from this branch.
- `CHANGELOG.md` top version (`## [x.y.z]`) with no tag and no tag at all in the repository: this is the first release. Keep that version, skip step 3, and only confirm the section describes every change.
- The target tag already exists locally or on `origin`: stop.

## 2. Collect every change

The release contains three sources. Read all of them:

```sh
git log --oneline <last-tag>..HEAD          # committed since the last tag (all history when there is no tag)
git diff <last-tag>..HEAD --stat
git diff --cached                            # staged
git diff                                     # unstaged
git ls-files --others --exclude-standard     # untracked
```

- Read the diffs of `pkit/` in full, not only the stat: the version depends on what changed in the exported API and in behavior.
- Untracked files are part of the release only when they belong to the project (code, tests, docs, CI). Never include `.env*`, credentials, keys, local editor or agent settings: list them and leave them out.
- Changes unrelated to each other are fine in one release; changes that look unfinished (failing tests, `TODO` in new code, debug prints) are a stop.

## 3. Decide the bump

Evidence first, then judgment.

`gorelease` refuses a working tree with uncommitted changes, so run it on a throwaway commit of the current state in a temporary worktree. This leaves the user's index and files untouched:

```sh
tmp=$(mktemp -d)
GIT_INDEX_FILE=$tmp/index git read-tree HEAD
GIT_INDEX_FILE=$tmp/index git add -A
commit=$(git commit-tree "$(GIT_INDEX_FILE=$tmp/index git write-tree)" -p HEAD -m preview)
git worktree add --quiet --detach "$tmp/wt" "$commit"
(cd "$tmp/wt" && go run golang.org/x/exp/cmd/gorelease@latest -base=<last-tag>)
git worktree remove --force "$tmp/wt"; rm -rf "$tmp"
```

With no previous tag, use `-version=<the CHANGELOG version>` instead of `-base`: it only confirms the version is valid.

`gorelease` compares the exported API with the last tag and prints incompatible and compatible changes plus a suggested version. It cannot see behavior changes, so read the diff too.

| Change | Kind |
| --- | --- |
| Exported identifier removed or renamed; signature, field or type changed incompatibly; a sentinel error or `Code` removed or renamed; behavior that callers rely on changed (a request that passed now fails or the reverse, different data returned, different error code); minimum Go version raised in a way that breaks users | breaking |
| New exported identifier, new option or field with a backward-compatible zero value, new error code returned only in new situations, behavior added without changing existing results | feature |
| Bug fix that makes the code match `USAGE.md` and `README.md`, docs, tests, CI, internal refactor, performance, dependency bump without API change | fix |

Apply semantic versioning to the last tag `vX.Y.Z`:

- `X >= 1`: breaking → MAJOR (`v(X+1).0.0`), feature → MINOR (`vX.(Y+1).0`), fix → PATCH (`vX.Y.(Z+1)`).
- `X == 0` (initial development): breaking → MINOR, feature → MINOR, fix → PATCH. Moving to `v1.0.0` is a MAJOR the user decides: do it only when they ask for it.
- Only docs, tests or CI changed: PATCH, or no release when nothing users consume changed; say so and stop.

The highest kind wins. Write down the bump with one line of reason per change that drove it; this goes in the report.

## 4. MAJOR from v2 on: the module path changes

Go requires major version 2 and above in the module path. When the new tag is `v2.0.0` or higher and the path does not end in that major yet:

- `go.mod`: `module github.com/yellyoshua/endpoint-permissions-kit-go/vN`.
- Every import of the module in `.go` files, `README.md`, `USAGE.md` and `CONTRIBUTING.md` gets the `/vN` suffix.
- `go get` lines in the docs use the `/vN` path.

## 5. Update the docs

`CHANGELOG.md` follows Keep a Changelog:

- Move the content of `## [Unreleased]` (when present) into the new section and leave `## [Unreleased]` empty above it only if it was there before.
- New section right below the intro: `## [X.Y.Z] - YYYY-MM-DD` (today, `date +%F`), with only the groups that apply, in this order: `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`.
- One bullet per user-visible change, written for users of the Go API: name the exported identifiers, say what they do now. Prefix breaking bullets with `**Breaking.**` and add a `### Migration` list when callers must change code.
- Add the link reference at the bottom: `[X.Y.Z]: https://github.com/yellyoshua/endpoint-permissions-kit-go/releases/tag/vX.Y.Z`, newest first.

Also update `README.md` and `USAGE.md` when the public API or behavior changed and they do not describe it yet.

## 6. Check

```sh
test -z "$(gofmt -l .)"
go vet ./...
go run honnef.co/go/tools/cmd/staticcheck@latest ./...
go test -race -count=1 ./...
go mod tidy && git diff --exit-code go.mod
```

Any failure: stop, report the exact output, tag nothing.

## 7. Commit and tag

```sh
git add -A -- <the files of step 2 that belong to the release> CHANGELOG.md
git commit -m "chore(release): vX.Y.Z"
git tag -a vX.Y.Z -m "vX.Y.Z" -m "<the CHANGELOG section of this version>"
```

- Stage by explicit path, never `git add .` blindly: what you excluded in step 2 stays out.
- An annotated tag (`-a`), on the release commit.
- Do not push. The push publishes the version and cannot be undone once the proxy fetches it.

## 8. Report

- Version: `vLAST → vX.Y.Z` and the kind (MAJOR, MINOR or PATCH) with the reasons from step 3, including the `gorelease` verdict.
- Files changed, and any file left out of the release with the reason.
- The check results.
- The commands to publish, for the user to run:

  ```sh
  git push origin main
  git push origin vX.Y.Z
  ```

- To undo before pushing: `git tag -d vX.Y.Z && git reset --soft HEAD~1`.
