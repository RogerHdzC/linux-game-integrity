# Experimental eBPF observer

This is an independent lab prototype, not part of the inventory agent or verifier.
It observes native x86-64 `getpid` entry on `raw_tracepoint/sys_enter`, filtered
by the exact cgroup v2 ID before constructing events. It reads the syscall number
but no syscall arguments, task identity, process memory, filenames or content.
The raw hook still executes its filter on other tasks' syscall entries; this
experiment does not demonstrate zero overhead outside the selected cgroup.

Status: compilation and offline synthetic tests only. Kernel verifier acceptance,
attachment, live isolation, loss behavior, cleanup and overhead remain untested.
Ubuntu 26.04.1 / kernel 7.0.0-44-generic is the initial candidate, not a supported
configuration claim. TPM provenance, boot/IMA coverage and trusted policy remain
separate gates. No output establishes cheat absence or Vanguard compatibility.

## Build on the development machine

Requires native x86-64 Ubuntu 24.04 development tools: Clang 18.1.3, make,
binutils, libc/Linux headers, zlib development files, libelf.so.1, Python 3.12+
and dpkg-deb. The build downloads and verifies libbpf 1.7.0 and Ubuntu
libelf-dev 0.190-1.1ubuntu0.1, extracting them under ignored `target/ebpf/`.
It does not install packages, load programs or invoke sudo. The libbpf release
provides the loader, map and ring-buffer APIs and matches the 1.7 series reported
by the lab's bpftool; this is a fixed experiment dependency, not a latest-version
claim. The extracted libelf headers
support compiling it without installing a development package on the host.

```bash
umask 077
python3 experiments/ebpf/build.py --lab-kernel 7.0.0-44-generic
python3 -m unittest discover -s experiments/ebpf/tests -v
# Repeat from the verified download cache without network access:
python3 experiments/ebpf/build.py --offline --lab-kernel 7.0.0-44-generic
```

The source archives are locked by URL and SHA-256 in build.py. The extracted
development package comes from the dated Ubuntu snapshot, avoiding replacement
of old versions in rolling archives. The private
manifest records source commit, dirty flag, individual source hashes, compiler,
system build-package versions, declared lab kernel and artifact checksums. A
dirty build is identifiable but is not a release: rebuild from the published
clean commit after CI passes. Copy `lgi-runner`, `lgi-workload`, `manifest.json`
the copied `analyze.py` and `licenses/` into a private temporary lab directory. The
runner embeds its BPF object; no external object or arbitrary program is loaded.
Verify copied hashes against the manifest before invoking privileges.

libbpf is statically linked; the runner dynamically requires libelf.so.1,
libz.so.1 and glibc. Inspect `readelf -d` and the manifest, and confirm these
libraries exist on the lab. If missing, stop and propose private Ansible setup.
Do not install a compiler or rebuild on the lab. Keep vendor licenses with any
redistributed artifact; libbpf uses its upstream dual-license terms. The BPF
source and shared event definitions are dual GPL-2.0-only OR BSD-2-Clause;
the userspace sources are Apache-2.0. Included license files accompany the bundle.

## Interfaces and failure semantics

```text
lgi-runner CGROUP COUNT INTERVAL_US UID GID MODE
lgi-workload COUNT INTERVAL_US
```

COUNT is 1..1,000,000; INTERVAL_US is 0..100,000. UID and GID must be nonzero.
MODE is `observe`, `baseline`, `outside` or `saturation`. The runner requires
explicit owner invocation as root; it never elevates itself or grants capabilities.
This is a deliberately restricted initial privilege boundary, not a production
least-privilege loader. BPF tracing normally involves CAP_BPF/CAP_PERFMON and
cgroup task placement needs separate permissions; actual kernel restrictions
remain to be tested. Do not disable current security controls to make it load.

The supplied cgroup must already be an empty, childless cgroup v2 directory
directly under `/sys/fs/cgroup`, named `lgi-ebpf-` followed by lowercase letters,
digits or hyphens. The runner does not create or remove it, change controllers,
mount filesystems, pin objects or install services. It moves only its own child.
In `outside` mode it leaves that child outside the selected empty cgroup.
Use a dedicated lab with no other writer to this cgroup during the run.

The child is forked before BPF descriptors exist. It clears supplementary groups,
drops GID/UID, clears permitted/effective/inheritable capabilities, enables
no-new-privileges and confirms readiness before attachment.
A parent-death SIGKILL is armed again after the identity change. The child waits
for the parent to attach before making the exact direct syscalls. It cannot
inherit sensor handles or run an arbitrary executable. Workload deadline is
30 seconds; the runner's alarm is 60 seconds. An external owner timeout remains
necessary for stopped processes or uninterruptible kernel/filesystem operations.

Events are JSON Lines with exactly `version`, `type`, `kind`, `monotonicNs` and
`sequence`. Sequence numbers are unique run-local attempts, not timestamps or a
guarantee of cross-CPU delivery order. The 24-byte binary ABI stays private to
the embedded sensor/runner pair; JSON is an experimental version-1 interface.

The final summary reports workload count/interval, expected selected events,
attempted/submitted/reservation-failed/consumed counts, workload completion,
collection completeness, detachment, elapsed workload time, collector peak RSS,
and collector/workload CPU time. Stimulus is explicitly `synthetic`; real kernel
observations from that stimulus remain OS-dependent and unauthenticated.

`observe` expects COUNT events. `outside` expects zero, with a completed workload.
`baseline` loads no sensor, so collectionComplete is always false even when the
workload succeeds. `saturation` deliberately consumes nothing until the workload
exits; a burst exceeding ring capacity should yield explicit reservation losses.
Counters are read after workload exit and detachment, and queued events are
drained before reconciliation. Completeness requires the expected attempt count,
no reservation losses, all submissions consumed, valid unique events, successful
workload completion and detachment. Missing/error data cannot satisfy these gates.

Exit codes: 0 = complete observation/isolation or successful baseline workload;
1 = failed/incomplete experiment, including expected saturation losses;
2 = invalid arguments; 3 = handled interruption. Early failure or forced death
may leave no summary. Missing/truncated output is incomplete, never success.
Errors use fixed reason codes instead of raw libbpf paths or addresses.

## Owner-executed laboratory procedure

These commands are instructions for the lab owner, not authorization for an agent
to invoke sudo. Keep console/recovery available. Persistent preparation belongs
in private Ansible. The only temporary host changes below are a dedicated cgroup
and run-owned tasks/maps/attachment; they must be removed at the end.

Use the copied artifact directory for `lgi_bundle` and a fresh private report
directory. Run as the ordinary lab user, never UID/GID zero:

```bash
umask 077
lgi_bundle=/absolute/path/to/private/copied-artifacts
lgi_reports=$(mktemp -d /tmp/lgi-ebpf-reports.XXXXXXXX)
lgi_uid=$(id -u)
lgi_gid=$(id -g)
lgi_cgroup=/sys/fs/cgroup/lgi-ebpf-run-$$
test "$lgi_uid" -ne 0
test "$lgi_gid" -ne 0
python3 - "$lgi_bundle" <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
manifest = json.loads((root / 'manifest.json').read_text())
assert not manifest['sourceDirty'], 'Rebuild from the clean published source'
for name in ('lgi-runner', 'lgi-workload', 'analyze.py'):
    assert hashlib.sha256((root / name).read_bytes()).hexdigest() == manifest['artifacts'][name]
print('Artifact hashes match the local manifest; this is not a provenance signature.')
PY
cat /proc/sys/kernel/tainted > "$lgi_reports/taint-before.txt"
systemctl --failed --no-legend --no-pager > "$lgi_reports/failed-before.txt"
sudo bpftool -j prog show > "$lgi_reports/programs-before.json"
sudo bpftool -j map show > "$lgi_reports/maps-before.json"
sudo mkdir -- "$lgi_cgroup"
```

Run correctness, isolation and saturation separately. The saturation command is
expected to exit 1; do not hide its status or count it as an observation pass.

```bash
sudo timeout --signal=TERM --kill-after=5s 65s "$lgi_bundle/lgi-runner" \
  "$lgi_cgroup" 1000 1000 "$lgi_uid" "$lgi_gid" observe > "$lgi_reports/observe.jsonl"
python3 "$lgi_bundle/analyze.py" "$lgi_reports/observe.jsonl"
sudo timeout --signal=TERM --kill-after=5s 65s "$lgi_bundle/lgi-runner" \
  "$lgi_cgroup" 1000 1000 "$lgi_uid" "$lgi_gid" outside > "$lgi_reports/outside.jsonl"
python3 "$lgi_bundle/analyze.py" "$lgi_reports/outside.jsonl"
sudo timeout --signal=TERM --kill-after=5s 65s "$lgi_bundle/lgi-runner" \
  "$lgi_cgroup" 1000000 0 "$lgi_uid" "$lgi_gid" saturation > "$lgi_reports/saturation.jsonl"
```

Require reservationFailed > 0 and collectionComplete false in saturation, and
verify `attempted = submitted + reservationFailed` and `submitted = consumed`.
An attachment failure is a failed test, not a successful loss test. If the kernel
rejects the hook/helper or privileges, retain the failure and stop; no fallback
changes to policies, mounts, Secure Boot, firmware, TPM or modules are permitted.

For lifecycle negatives, run the following commands individually and record each
nonzero status and elapsed time. TERM should produce owner-timeout status 124;
KILL should produce status 137. `--foreground` signals the runner alone so the
KILL case exercises the child's parent-death mechanism. The full-device output
case should exit 1. These are expected negatives, not successful observations.

```bash
sudo timeout --foreground --signal=TERM --kill-after=5s 0.2s "$lgi_bundle/lgi-runner" \
  "$lgi_cgroup" 1000000 1000 "$lgi_uid" "$lgi_gid" observe > "$lgi_reports/term.jsonl"
sudo timeout --foreground --signal=KILL 0.2s "$lgi_bundle/lgi-runner" \
  "$lgi_cgroup" 1000000 1000 "$lgi_uid" "$lgi_gid" observe > "$lgi_reports/kill.jsonl"
sudo timeout --signal=TERM --kill-after=5s 65s "$lgi_bundle/lgi-runner" \
  "$lgi_cgroup" 1000 1000 "$lgi_uid" "$lgi_gid" observe > /dev/full
```

After each case, wait up to five
seconds for its child to disappear; require an empty `cgroup.procs` and no
run-owned programs/maps compared with snapshots. If resources remain or health
changes, stop further tests and use the console/recovery procedure. Never remove
objects belonging to another process. Actual kernel cleanup after SIGKILL must
be measured; offline tests do not demonstrate it.

For performance, run ten alternating baseline/observe pairs with identical
COUNT=1000 and INTERVAL_US=1000, naming them `baseline-1.jsonl`, `observe-1.jsonl`,
through `baseline-10.jsonl`, `observe-10.jsonl`:

```bash
lgi_pairs=()
for lgi_i in {1..10}; do
  for lgi_mode in baseline observe; do
    lgi_file="$lgi_reports/$lgi_mode-$lgi_i.jsonl"
    sudo timeout --signal=TERM --kill-after=5s 65s "$lgi_bundle/lgi-runner" \
      "$lgi_cgroup" 1000 1000 "$lgi_uid" "$lgi_gid" "$lgi_mode" > "$lgi_file" || break 2
    lgi_pairs+=("$lgi_file")
  done
done
python3 "$lgi_bundle/analyze.py" --compare "${lgi_pairs[@]}"
```

Run in Bash. Stop on the first failed pair and investigate before repeating. The
analyzer requires all ten matching pairs and reports median/min/max slowdown,
sample standard deviation and maximum collector RSS. The provisional gate is
median slowdown <= 10% and collector RSS <= 64 MiB. CPU metrics remain in each
summary. This paced stimulus measures only this workload; CPU, kernel-map memory
and outside-cgroup overhead require separate interpretation. A failed gate stays
failed; do not tune limits after observing results to manufacture a pass.

Finally, collect post-run snapshots and compare health before cleanup:

```bash
cat /proc/sys/kernel/tainted > "$lgi_reports/taint-after.txt"
systemctl --failed --no-legend --no-pager > "$lgi_reports/failed-after.txt"
sudo bpftool -j prog show > "$lgi_reports/programs-after.json"
sudo bpftool -j map show > "$lgi_reports/maps-after.json"
cat "$lgi_cgroup/cgroup.procs"
sudo rmdir -- "$lgi_cgroup"
```

The cgroup must be empty and removal must succeed, including after negatives.
Compare taint, failed units and the specific BPF objects created by the run;
unrelated changes require investigation rather than broad deletion. These are
limited health checks, not application end-to-end tests. Keep reports private
with directory mode 0700 and files 0600; transfer them back only into ignored
`reports/` for review. No live report is a CI artifact. Independent review and
successful owner-run tests remain required before reporting kernel results.
