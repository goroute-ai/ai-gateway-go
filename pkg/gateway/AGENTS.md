# Public Go SDK (`pkg/gateway/`)

Pure-public embeddable SDK (`pkg/gateway`) and thin remote client (`pkg/gateway/client`).

- **Surface Isolation:** Zero `internal/*` type leaks (`TestPublicAPISurfaceHasNoInternalTypeLeaks`); keep `client/` isolated with zero `internal/` imports.
- **Godoc & Examples:** Zero `internal/` references in godoc; add runnable `Example*` tests for key entrypoints.
- **Refs:** [`.agents/rules/10-go-architecture.md`](../../.agents/rules/10-go-architecture.md) | [`goroute-go-review`](../../.agents/skills/goroute-go-review/SKILL.md)
