# AGENTS.md

Agent guide for `oakwood-commons/scafctl-plugin-auth-entra`, a scafctl auth-handler plugin exposing the `entra` (Microsoft Entra ID) auth handler.

## Commands

Repository tasks live in root `actions.yaml`. Run them with `scafctl run action <name>`:

~~~bash
scafctl run action build         # Build dist/scafctl-plugin-auth-entra (CGO_ENABLED=0)
scafctl run action test          # Run unit tests with -race and -shuffle=on
scafctl run action test-cover    # Run tests with atomic coverage into cover/cover.out
scafctl run action format-check  # Fail if any Go file needs gofmt -s
scafctl run action lint          # Run golangci-lint run ./...
scafctl run action lint-fix      # Run golangci-lint run --fix ./...
scafctl run action bench         # Run benchmarks with memory allocation stats
scafctl run action clean         # Remove dist/, cover/, coverage.out
scafctl run action ci            # Full local gate: format-check, lint, test, build
~~~

Validate solution definitions after editing `actions.yaml` or `examples/solution.yaml`:

~~~bash
scafctl validate -f actions.yaml
scafctl validate -f examples/solution.yaml
~~~

To validate `examples/solution.yaml` against a locally built binary before publishing:

~~~bash
scafctl run action build
scafctl build plugin --force --name entra --kind auth-handler --version 99.0.0 --platform "$(go env GOOS)/$(go env GOARCH)=dist/scafctl-plugin-auth-entra"
scafctl validate -f examples/solution.yaml
~~~

## Package Layout

- `cmd/scafctl-plugin-auth-entra/main.go`: Plugin entrypoint calling `sdkplugin.ServeAuthHandler(&entra.Plugin{})`.
- `internal/entra/`: `entra.Plugin` implementation of `AuthHandlerPlugin`, `ServerMode`, and `AuthGroupsProvider` (CLI interactive/PKCE, paste-back, device-code, service-principal, and workload-identity flows; server-mode workload-identity, client-credentials, and OBO delegation; Microsoft Graph `GetGroups`; bounded HTTP/Graph client caches; and unit/benchmark tests).
- `internal/cache/`: Generic TTL cache (`ttlcache.go`) backing server-mode token caching.
- `internal/clock/`: Injectable clock abstraction (`clock.go`, `mock.go`) for deterministic expiry testing.
- `actions.yaml`: Root scafctl Solution defining local and CI tasks.
- `examples/solution.yaml`: Minimal example solution exercising the `entra` auth handler.
- `.github/workflows/ci.yaml`: Calls `oakwood-commons/.github/.github/workflows/go-ci.yml@v1` (`DCO`, `Lint`, `Test`, `Validate`).
- `.github/workflows/release.yaml`: Calls `oakwood-commons/.github/.github/workflows/plugin-release.yml@v1` (GoReleaser v2, Cosign signing, OCI catalog publish and index refresh via `GITHUB_TOKEN`).
- `.github/workflows/benchmark.yaml`: Pull request benchmark comparison (`benchstat`) when Go files change.

## Key Invariants

- **Auth-handler contract coherence**: `GetAuthHandlers`, `ConfigureAuthHandler`, `Login`, `Logout`, `GetStatus`, `GetToken`, `GetGroups`, `ListCachedTokens`, `PurgeExpiredTokens`, `StopAuthHandler`, `DetectAvailableFlows`, and `ActivateServerMode` must agree on `HandlerName` (`"entra"`), flows (`interactive`, `device_code`, `service_principal`, `workload_identity`), and capabilities (`scopes_on_login`, `scopes_on_token_request`, `tenant_id`, `federated_token`, `callback_port`).
- **Stateless per-RPC profile and settings isolation**: Honor `auth.ProfileFromContext(ctx)` and `sdkplugin.RequestSettingsFromContext(ctx)` without racing on mutable plugin-global config; scope persisted secrets under `scafctl.auth.entra.` (hex-encoding non-empty profile names) and coordinate per-profile credential mutations via `profileLock(ctx)` without holding locks across external HTTP or browser I/O.
- **Token, secret, and transport hygiene**: Never log raw access tokens, refresh tokens, client secrets, or federated assertions; reuse bounded `httpc` HTTP/Graph client caches rather than recreating transports per RPC.
- **Formatting and lint**: Keep all Go code `gofmt -s` clean and pass `golangci-lint` (`.golangci.yml`) and `go mod tidy` with no diff.
- **Testing**: Write table-driven tests using `testify`, keep tests `-race`-clean, and maintain 70%+ coverage on new or changed code.

## Commits and PRs

- Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/).
- Every commit must include both DCO sign-off (`-s`) and a cryptographic signature (`-S`): `git commit -s -S`.
- Keep all code, comments, docs, and examples strictly public open-source content.
- Follow `REVIEW.md` for code review criteria.
