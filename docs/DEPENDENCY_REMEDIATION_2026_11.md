# Development dependency remediation

The 2026-11-26 documentation publication triggered CI run
[45935808150](https://github.com/RogerHdzC/linux-game-integrity/actions/runs/45935808150).
Rust/contracts and secret scanning passed. All 25 verifier tests passed, but the
development audit failed on two moderate advisories disclosed after consolidation:

- [Glob cancellation bypass](https://github.com/advisories/GHSA-3g3m-2fjr-6pw4),
  patched in 14.0.2.
- [Minimatch pattern amplification](https://github.com/advisories/GHSA-g3hv-75wg-m249),
  patched in 11.0.1.

Pin these transitive development dependencies using npm overrides and regenerate
the lockfile. This avoids downgrading Jest or reducing audit thresholds. The
major-version overrides require full verifier regressions; dependency consumers
must be rechecked when updating Jest or its coverage tooling. Runtime dependencies
are unchanged. The historical October results remain historical observations.

Observed locally after remediation: all 25 verifier tests passed against a
disposable PostgreSQL 16.15 container, formatting/build passed, and both runtime
and full npm audits returned zero findings. Rust formatting, Clippy, 18 Cargo
tests and 22 Python contract/audit tests passed. The OSV query returned no known
advisories for the 16 pinned Rust/Python versions queried. These are observations
from this run, not guarantees about future advisories.
