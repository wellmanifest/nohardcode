# Error Catalog — `wellmanifest/nohardcode`

Canonical diagnostic and rule codes defined by [`../docs/SPEC.md`](../docs/SPEC.md) and [`../nohardcode-policy.json`](../nohardcode-policy.json).

| Code | Default Severity | Description |
|---|---|---|
| `NOHARDCODE-001`–`004` | `warning` | Configurable values/defaults that should be externalized (see [SPEC.md](../docs/SPEC.md)). |
| `NOHARDCODE-005`–`007` | `error` | Hardcoded secrets, credentials, or environment-specific endpoints (see [SPEC.md](../docs/SPEC.md)). |
| `NOHARDCODE-008` | `warning` | Hardcoded thresholds/heuristics (see [SPEC.md](../docs/SPEC.md)). |
| `NOHARDCODE-009` | `error` | Hardcoded security/access-control policy constants (see [SPEC.md](../docs/SPEC.md)). |
| `NOHARDCODE-010`–`012` | `warning` | Hardcoded ranking/scheduling/UI parameters (see [SPEC.md](../docs/SPEC.md)). |
| `NOHARDCODE-013` | `error` | Hardcoded cryptographic or verification parameters (see [SPEC.md](../docs/SPEC.md)). |
| `NOHARDCODE-014` | `warning` | Hardcoded model/hardware identifiers (see [SPEC.md](../docs/SPEC.md)). |
| `NOHARDCODE-015` | `error` | Hardcoded production bindings/URLs (see [SPEC.md](../docs/SPEC.md)). |
| `NOHARDCODE-016`–`017` | `warning` | Hardcoded parser/extractor or prompt literals (see [SPEC.md](../docs/SPEC.md)). |
| `NOHARDCODE-018` | `warning` | Hand-maintained registry list where a declarative `registry_dsl` binding is expected (see [SPEC.md](../docs/SPEC.md)). |
