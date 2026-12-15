# Agent instructions: terraform-provider-keystile

The rules of the [root AGENTS.md](../AGENTS.md) hold here too. How the
provider works is in
[docs/architecture.md](../docs/architecture.md#terraform-provider), and how
to run its tests in [CONTRIBUTING.md](../CONTRIBUTING.md#development).

- Before a change is done, in this directory: `gofmt -l .` prints nothing,
  and `go mod tidy -diff`, `go vet ./...` and `go test ./...` pass
  (`nix develop ..#go -c <command>`).
- `docs/` is generated from the schema and `examples/`. Do not edit it by
  hand; after changing either, run `nix develop ..#tfacc -c ./scripts/docs.sh`
  and commit the result.
- `internal/client/` is written by hand against
  [docs/openapi.yaml](../docs/openapi.yaml); change it with the API.
- A credential's value stays out of plans and logs: `value` is sensitive,
  and `value_wo` is write-only.
- When the server normalizes a value, keep the configuration's spelling, so
  that plans show no change.
- Sessions, users, API tokens and run tokens are not resources; a run token
  must never sit in the state.
- The provider is released from its own repository
  ([ADR 011](../docs/adr/011-release-the-provider-from-its-own-repository.md),
  [docs/release.md](../docs/release.md)).
