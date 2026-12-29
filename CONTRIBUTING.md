# Contributing to ResQMesh

ResQMesh follows a strict phase-gated workflow (see [`docs/MVP_AND_ROADMAP.md`](docs/MVP_AND_ROADMAP.md)).

## Working Rules

1. **Docs before code:** Protocol changes go into [`docs/PROTOCOL.md`](docs/PROTOCOL.md) and [`protocol/schema.cddl`](protocol/schema.cddl) first, with updated cross-language test vectors.
2. **Record major decisions:** Add a short ADR under `docs/adr/` explaining context, options, decision, and trade-offs.
3. **Never fake results:** Real-phone metrics, test outputs, and benchmarks must come from actual runs. Mark unverified items explicitly.
4. **Never weaken security to pass CI:** Do not delete tests, bypass auth checks, weaken crypto parameters, or commit secrets.
5. **Synthetic data only:** All dev, test, demo, and triage fixtures must use synthetic data.
6. **Pin versions:** Record verified dependency versions and maintenance notes in [`docs/DEPENDENCIES.md`](docs/DEPENDENCIES.md).

## Commit & PR Checks

- Keep changes scoped to the active phase.
- Update relevant documentation and `docs/KNOWN_LIMITATIONS.md` when trade-offs change.
- Run local checks and confirm CI passes (secret scan, hygiene, and module tests once introduced).
