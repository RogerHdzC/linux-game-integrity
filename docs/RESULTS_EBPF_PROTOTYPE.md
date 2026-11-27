# eBPF prototype: development results

Executed 2026-11-26 on the development machine. No BPF program was loaded, no
privileged lab test was run, and no lab host configuration was changed. The
earlier read-only readiness observations remain distinct from these software
checks. The owner executes future kernel tests using the
[runbook](../experiments/ebpf/README.md).

## Implemented

- C/libbpf runner with an embedded syscall-entry observer, exact cgroup selection,
  a 1 MiB ring buffer and independent attempted/submitted/reservation-loss counts.
- Bounded direct-syscall synthetic workload; child identity/capability dropping,
  readiness handshake, parent-death signal and no inherited BPF descriptors.
- Observation, baseline, outside-cgroup and saturation modes, versioned minimal
  JSONL, strict event validation and post-detachment counter reconciliation.
- Report analyzer and ten-pair performance comparison with explicit provisional
  gates; artifact hashes, source/build manifest and bundled license notices.
- Checksum-locked libbpf 1.7.0/libelf development inputs and Clang 18.1.3 build.
  New CI job compiles and runs offline tests without loading a sensor.

## Observed locally

| Check | Result |
|---|---|
| Experimental BPF/userspace compilation | Passed with -Wall -Wextra -Werror |
| Offline experimental suite | 11 tests passed; report fixtures and injected events synthetic; artifact hashes/private modes checked against the build |
| Actual collector callback negatives | Duplicate/truncated event and full-output failures detected; blocked-pipe write interrupted by test alarm |
| Standalone workload | 1,000 direct syscalls completed as ordinary user; no attached sensor |
| Clang static analyzer | No diagnostics for runner/core in executed checks |
| Core ASan/UBSan assertions | Passed with leak detection disabled because LeakSanitizer cannot run under the sandbox's tracing environment |
| Rust format / Clippy | Passed |
| Cargo tests | 18 passed |
| Python contracts/audit tests | 22 passed |
| Verifier regression after prerequisite dependency repair | 25 passed with disposable PostgreSQL 16.15 |

The prerequisite dependency repair passed
[CI run 45936183251](https://github.com/RogerHdzC/linux-game-integrity/actions/runs/45936183251).
Its npm runtime/full audits returned zero findings locally. See
[dependency remediation](DEPENDENCY_REMEDIATION_2026_11.md). This does not claim
that the C dependencies were included in the Rust/Python OSV query.

The first prototype publication's existing quality, verifier and secrets jobs
passed, but its new offline build encountered HTTP 404 for the pinned development
package on the rolling Ubuntu archive. The build now uses the 2026-10-28 Ubuntu
snapshot; the downloaded package matched the unchanged pinned SHA-256. Dependency
names are printed before verification so download failures can be diagnosed.
Directory-scan failures in cgroup selection also explicitly stop the runner.

All four jobs, including the new experimental build/offline suite, then passed
for the functional snapshot fix in
[CI run 45937881387](https://github.com/RogerHdzC/linux-game-integrity/actions/runs/45937881387).
The build now also enforces mode 0700 on its output directory and mode 0600 on
the private manifest; an additional offline case checks those modes and artifact
checksums. Kernel execution remains pending regardless of these software results.

## Pending gates

Kernel verifier acceptance and attachment, real cgroup isolation, saturation
loss accounting, termination/SIGKILL/timeout cleanup, measured resource overhead,
post-run health and independent review remain pending. No performance number or
supported-kernel claim is inferred from compilation or synthetic tests.

The owner has confirmed console/recovery readiness; an independently observed
recovery exercise is not recorded here. Hardware provenance, enrollment, boot/IMA
reconstruction and trusted baselines remain separate incomplete roadmap phases.
No experimental collection result changes the verifier's attestation decisions.
