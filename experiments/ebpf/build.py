#!/usr/bin/env python3
"""Build locally with checksum-locked sources; never install or load anything."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import shutil
import subprocess
import tarfile
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path(__file__).resolve().parent
OUT = ROOT / "target/ebpf"
DOWNLOADS = {
    "libbpf-v1.7.0.tar.gz": (
        "https://codeload.github.com/libbpf/libbpf/tar.gz/refs/tags/v1.7.0",
        "7ab5feffbf78557f626f2e3e3204788528394494715a30fc2070fcddc2051b7b",
    ),
    "libelf-dev.deb": (
        "https://snapshot.ubuntu.com/ubuntu/20261028T000000Z/pool/main/e/elfutils/"
        "libelf-dev_0.190-1.1ubuntu0.1_amd64.deb",
        "81affb95c29f7323f2ae24386aaa1f61d311578e3e27c5f78ef7b7d55cd3cf49",
    ),
}


def run(*args, **kwargs):
    return subprocess.run(args, check=True, cwd=ROOT, **kwargs)


def capture(*args):
    return run(*args, stdout=subprocess.PIPE, text=True).stdout.strip()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--lab-kernel", required=True,
                        help="Declared candidate release, not a compatibility assertion")
    args = parser.parse_args()
    if platform.machine() != "x86_64":
        parser.error("Only native x86-64 is supported")
    compiler = capture("clang-18", "--version")
    if "clang version 18.1.3 " not in compiler.splitlines()[0]:
        parser.error("Clang 18.1.3 is required; do not silently change the build pin")
    OUT.mkdir(parents=True, exist_ok=True, mode=0o700)
    OUT.chmod(0o700)
    downloads = OUT / "downloads"
    downloads.mkdir(exist_ok=True)
    for name, (url, expected) in DOWNLOADS.items():
        print(f"Verifying pinned dependency: {name}", flush=True)
        dest = downloads / name
        if not dest.exists():
            if args.offline:
                parser.error(f"Missing cached dependency: {name}")
            temporary = dest.with_suffix(".partial")
            try:
                with urllib.request.urlopen(url, timeout=60) as response:
                    with temporary.open("wb") as output:
                        shutil.copyfileobj(response, output)
                if digest(temporary) != expected:
                    raise ValueError(f"Checksum mismatch: {name}")
                temporary.replace(dest)
            finally:
                temporary.unlink(missing_ok=True)
        if digest(dest) != expected:
            raise ValueError(f"Checksum mismatch: {name}")
    deps = OUT / "deps"
    deps.mkdir(exist_ok=True)
    # Re-extract verified inputs: do not trust a modified cached source directory.
    libbpf = deps / "libbpf-1.7.0"
    elf = deps / "libelf-dev"
    for directory in (libbpf, elf, OUT / "libbpf-obj", OUT / "libbpf-install"):
        if directory.exists():
            shutil.rmtree(directory)
    with tarfile.open(downloads / "libbpf-v1.7.0.tar.gz") as archive:
        archive.extractall(deps, filter="data")
    run("dpkg-deb", "-x", str(downloads / "libelf-dev.deb"), str(elf))
    includes = ["-I" + str(OUT / "libbpf-install/include"),
                "-I" + str(elf / "usr/include"), "-I" + str(SOURCE)]
    run("make", "-C", str(libbpf / "src"), "-j2", "BUILD_STATIC_ONLY=1", "NO_PKG_CONFIG=1",
        "CC=clang-18", "OBJDIR=" + str(OUT / "libbpf-obj"),
        "DESTDIR=" + str(OUT / "libbpf-install"), "INCLUDEDIR=/include",
        "LIBDIR=/lib", "UAPIDIR=/include",
        "CFLAGS=-O2 -g -I" + str(elf / "usr/include"), "install")
    flags = ["-O2", "-g", "-Wall", "-Wextra", "-Werror", "-std=gnu11"]
    run("clang-18", *flags, "-target", "bpf", "-mcpu=v3",
        "-I/usr/include/x86_64-linux-gnu", *includes,
        "-c", str(SOURCE / "sensor.bpf.c"), "-o", str(OUT / "sensor.bpf.o"))
    data = (OUT / "sensor.bpf.o").read_bytes()
    (OUT / "sensor_bytes.h").write_text(
        "/* Generated from the built BPF object. */\n"
        "static const unsigned char sensor_bytes[] = {\n" +
        ",\n".join(",".join(str(b) for b in data[i:i + 32])
                    for i in range(0, len(data), 32)) + "\n};\n")
    run("clang-18", *flags, *includes, "-I" + str(OUT),
        str(SOURCE / "runner.c"), str(SOURCE / "core.c"),
        str(OUT / "libbpf-install/lib/libbpf.a"),
        "-l:libelf.so.1", "-lz", "-o", str(OUT / "lgi-runner"))
    run("clang-18", *flags, *includes, str(SOURCE / "workload.c"),
        str(SOURCE / "core.c"), "-o", str(OUT / "lgi-workload"))
    run("clang-18", *flags, *includes, str(SOURCE / "tests/core_test.c"),
        str(SOURCE / "core.c"), "-o", str(OUT / "core-test"))
    run("clang-18", *flags, *includes, "-I" + str(OUT),
        str(SOURCE / "tests/stream_test.c"), str(SOURCE / "core.c"),
        str(OUT / "libbpf-install/lib/libbpf.a"),
        "-l:libelf.so.1", "-lz", "-o", str(OUT / "stream-test"))
    shutil.copyfile(SOURCE / "analyze.py", OUT / "analyze.py")
    licenses = OUT / "licenses"
    licenses.mkdir(exist_ok=True)
    for name in ("LICENSE", "LICENSE.BSD-2-Clause", "LICENSE.LGPL-2.1"):
        shutil.copyfile(libbpf / name, licenses / ("libbpf-" + name))
    shutil.copyfile(SOURCE / "LICENSE.GPL-2.0", licenses / "sensor-GPL-2.0")
    shutil.copyfile(SOURCE / "LICENSE.BSD-2-Clause", licenses / "sensor-BSD-2-Clause")
    shutil.copyfile(ROOT / "LICENSE", licenses / "userspace-Apache-2.0")
    artifacts = ["sensor.bpf.o", "lgi-runner", "lgi-workload", "analyze.py"]
    packages = ["libc6-dev", "linux-libc-dev", "libelf1t64", "zlib1g-dev", "binutils", "make"]
    manifest = {
        "version": 1,
        "sourceCommit": capture("git", "rev-parse", "HEAD"),
        "sourceDirty": bool(capture("git", "status", "--porcelain", "--untracked-files=normal")),
        "sourceHashes": {str(p.relative_to(ROOT)): digest(p)
                         for p in sorted(SOURCE.rglob("*")) if p.is_file() and
                         "__pycache__" not in p.parts},
        "compiler": compiler,
        "labKernelDeclared": args.lab_kernel,
        "target": "x86_64-linux-gnu / bpfel (BPF ISA v3)",
        "dependencies": {name: {"url": url, "sha256": checksum}
                         for name, (url, checksum) in DOWNLOADS.items()},
        "systemBuildInputs": capture("dpkg-query", "-W", *packages),
        "artifacts": {name: digest(OUT / name) for name in artifacts},
        "runnerElfDependencies": capture("readelf", "-d", str(OUT / "lgi-runner")),
    }
    manifest_path = OUT / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    manifest_path.chmod(0o600)
    print("Built experimental artifacts and private manifest in target/ebpf; nothing loaded.")


if __name__ == "__main__":
    main()
