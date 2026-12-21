# Besfort relay: notes for coding agents

`CLAUDE.md` only points here.

- Public repo (MIT; `pkg/sdk` and `internal/mcpserver` Apache-2.0). No customer data, real device configs, secrets or internal plans.
- Go 1.27.5 or newer. Standard library first; dependencies only with a permissive licence.
- Every tool is `sdk.Read`. Writes fail closed. Never weaken `readOnlyTransport` or the write check in `internal/mcpserver`.
- Every result goes through `internal/guard`; every call writes one audit line. No audit line, no result.
- Tests use `mock/fortios`. Fixtures in `mock/fortios/fixtures/` are synthetic; recorded fixtures must be scrubbed first (see the README there).
- Before a commit: `go test -race ./...`, `go vet ./...`, `scripts/third-party-notices.sh --check`. After a dependency change, run `scripts/third-party-notices.sh` and commit the result.
- Commits need a DCO sign-off (`git commit -s`).
- Write for people outside the project: tool texts, comments, docs, errors, logs, commits, issues and pull requests. Say what works now, in words a customer understands. No milestone, task or decision codes, and no notes about what comes later. `scripts/wording.sh` catches the common ones.
- Plain words in docs, short sentences, no em dashes.
