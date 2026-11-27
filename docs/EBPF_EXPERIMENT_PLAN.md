# Isolated eBPF observation experiment

Status on 2026-11-26: read-only lab preflight executed; implementation subsequently
authorized. An isolated prototype and offline tests now live in
[experiments/ebpf](../experiments/ebpf/README.md). No sensor has been loaded or
tested in the kernel. The owner confirmed a dedicated
disposable machine, local console access and tested recovery. These are owner
declarations, not independently observed recovery results.

## Readiness observations

Ordinary-user SSH inspection reported Ubuntu 26.04.1 LTS, x86-64 and kernel
7.0.0-44-generic. This candidate differs from the proposed Ubuntu 24.04 baseline;
it does not establish support for either release. The virtualization detector
returned `none`, a hint rather than physical-device attestation. Four logical
CPUs and approximately 14.6 GiB RAM were reported.

Mokutil reported Secure Boot enabled. Lockdown selected `integrity`, module
signature enforcement reported `Y`, and kernel taint was `0`. Kernel configuration
declared BPF, BPF syscall, JIT, BPF LSM and BTF support; vmlinux BTF was readable.
These declarations do not demonstrate successful loading or attachment.
`bpftool` was present; no compiler was found in the inspected command path.
No failed systemd units were listed; application health was not tested.

Unprivileged BPF was restricted (`unprivileged_bpf_disabled=2`) and
`perf_event_paranoid=4`. Tracefs and IMA policy/log interfaces were unreadable by
the ordinary account. The selected kernel configuration disabled IMA policy read
support. TPM device nodes and the TPM class entry were absent or inaccessible;
this does not prove that physical TPM hardware is absent. TPM-backed evidence
and attestation acceptance gates remain unproven.

Raw output stays in ignored local `reports/`, with directory mode 0700 and file
mode 0600. Inspection used no sudo, installs, mounts, policy changes, TPM commands
or program loading. Readiness does not complete Phase 2 or authorize execution of
Phase 6 or a custom module.

## Proposed experiment

Use a separate observation-only eBPF prototype and privileged loader, keeping the
inventory agent unprivileged. Observe one syscall tracepoint for a purpose-built
synthetic workload in a dedicated cgroup. Filter by that cgroup before constructing
events. Do not attach enforcement programs or observe game processes. A custom
`.ko` remains outside this plan.

Events should contain only a schema version, monotonic timestamp, event kind and
run-local sequence data. Exclude process arguments, filenames, content, user
identities, memory addresses and permanent identifiers. Keep cgroup selection and
diagnostics private; publish reviewed summaries only.

Proposed bounds: 1 MiB ring buffer, 30-second workload deadline and 60-second
supervisor deadline. Maintain attempted-event and reservation-failure counters
independently of the event stream. Ring-buffer reservation can fail without
blocking, so saturation must be visible as loss
([kernel documentation](https://www.kernel.org/doc/html/latest/bpf/ringbuf.html)).
Stop the workload, detach, drain and reconcile stable counters. Counter mismatch,
collector failure or an undrained buffer means incomplete evidence.

## Execution gates

Before implementation or loading, explicitly authorize the specific experiment
and privilege scope. Inspect available hooks, helpers, cgroup access and attachment
restrictions without changing controls. Tracing can require CAP_BPF and
CAP_PERFMON; establish actual loader/attachment requirements on the candidate
kernel. Do not grant capabilities or use sudo automatically
([kernel capability definitions](https://linux.googlesource.com/linux/kernel/git/bpf/bpf-next/+/refs/heads/master/include/uapi/linux/capability.h)).

Build on the development machine with justified, pinned compiler/libbpf versions.
Record source commit, build inputs, checksum and lab kernel. Persistent setup,
including any dedicated cgroup/service, belongs in private Ansible. Do not install
a toolchain on the lab or change Secure Boot, module signing, firmware, TPM,
mounts or security policies. If current controls prevent attachment, report the
restriction and stop the experiment.

Define owned resources and cleanup before loading. Prefer nonpersistent links/maps
without bpffs pinning. Verify that normal exit, timeout and collector termination
detach the sensor and leave no owned resources. Keep console/recovery available;
record pre/post health and kernel taint.

## Required test matrix

| Case | Expected observation |
|---|---|
| Known small synthetic workload | Workload count reconciles with delivered events and explicit losses |
| Matching workload outside selected cgroup | No out-of-scope events |
| Slow/stopped consumer and bounded burst | Reservation failures counted; incomplete coverage reported |
| Missing privilege, hook or unsupported feature | Clear failure; no successful-observation claim |
| Collector exit, termination and timeout | Detachment and cleanup verified |
| Sensor enabled/disabled comparison | Repeated timing and CPU/memory measurements with variance |
| Health and privacy review | No unrelated workload degradation or disallowed event fields |

Agree on overhead thresholds before execution. Do not present unmeasured targets
as results. Seek independent review before security conclusions. Successful
observation would not establish provenance, boot/IMA reconstruction, cheat absence
or Vanguard compatibility.
