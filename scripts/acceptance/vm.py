#!/usr/bin/env python3
"""The limits of native plugins and agent sessions, the systemd unit, and the
sandbox on a kernel without Landlock, in a virtual machine.

Boots Ubuntu 24.04 with systemd and cgroup v2 in QEMU, with the programs of this
checkout, and runs there: the tests that need a delegated control group (part
`tests`), packaging/entangled.service as docs/install.md installs it (part
`unit`), the default of Ubuntu for user namespaces with the AppArmor profile of
docs/operations.md (part `ubuntu`), and a boot without Landlock (part
`no-landlock`). Part `newer-kernel` repeats `tests` on the newest kernel that
Ubuntu 24.04 offers.

Needs Linux on x86-64, root, qemu-system-x86_64, mmdebstrap, mke2fs, git, and
the compiled test programs (docs/testing.md). Uses KVM if it is there.
"""

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time

from lib import REPO, arguments, execute, expect
import vm_guest

PACKAGES = ("systemd", "systemd-sysv", "dbus", "dbus-user-session", "libpam-systemd", "udev",
            "linux-image-virtual", "linux-image-virtual-hwe-24.04", "bubblewrap", "apparmor",
            "iproute2", "procps", "kmod", "util-linux", "python3", "sudo", "passwd", "gcc",
            "libc6-dev")
MIRROR = "http://archive.ubuntu.com/ubuntu"
SUITES = ("noble", "noble-updates")
NEEDS = ("qemu-system-x86_64", "mmdebstrap", "mke2fs", "git", "rustc")
UNIT = """\
[Unit]
Description=Acceptance tests of Entanglement
After=multi-user.target

[Service]
Type=oneshot
ExecStartPre=/usr/bin/mount -o x-mount.mkdir /dev/vdb /srv/programs
ExecStart=/usr/bin/python3 /srv/programs/vm_guest.py
ExecStopPost=/usr/bin/systemctl --no-block poweroff
StandardOutput=journal+console
StandardError=journal+console

[Install]
WantedBy=default.target
"""
# The compiler in the machine. It compiles a source file only once, because that
# takes a minute without KVM.
RUSTC = """\
#!/bin/sh
for source; do :; done
for word; do [ "$before" = -o ] && out=$word; before=$word; done
known=/srv/programs/compiled/$(sha256sum < "$source" | cut -c 1-64)
[ -f "$known" ] && exec cp "$known" "$out"
/srv/programs/rust/bin/rustc "$@" && cp "$out" "$known.$$" && mv "$known.$$" "$known"
"""
# The security modules of Ubuntu's kernel, without Landlock.
NO_LANDLOCK = "lsm=lockdown,capability,yama,integrity,apparmor"
# Part: which kernel, what is added to its command line, what the guest runs.
PARTS = {
    "tests": ("6.8", "", "tests"),
    "unit": ("6.8", "", "unit"),
    "ubuntu": ("6.8", "", "ubuntu"),
    "no-landlock": ("6.8", NO_LANDLOCK, "no-landlock"),
    "newer-kernel": ("newest", "", "tests"),
}
MEMORY_MB = 2048


def missing_tools(which=shutil.which):
    return [tool for tool in NEEDS if not which(tool)]


def image_key():
    """Changes when the image has to be built again."""
    text = json.dumps([PACKAGES, MIRROR, SUITES, UNIT])
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def version(name):
    """`vmlinuz-6.8.0-31-generic` as numbers, to compare."""
    return tuple(int(part) for part in name.split("-", 1)[1].replace("-", ".").split(".")
                 if part.isdigit())


def kernel(names, wanted):
    """The kernel image of the release `wanted`, or the newest one."""
    if wanted != "newest":
        names = [name for name in names if name.startswith(f"vmlinuz-{wanted}.")]
    expect(names, f"the image has no kernel {wanted}")
    return max(names, key=version)


def test_programs(deps):
    """The newest executable of each test program in `target/debug/deps`."""
    wanted = {name for programs in (vm_guest.CGROUP_TESTS, vm_guest.NO_LANDLOCK_TESTS)
              for names in programs.values() for name in names}
    found = {}
    for path in deps.iterdir():
        name, _, digest = path.name.rpartition("-")
        if name in wanted and digest.isalnum() and os.access(path, os.X_OK) and path.is_file():
            if name not in found or path.stat().st_mtime > found[name].stat().st_mtime:
                found[name] = path
    return found, sorted(wanted - set(found))


def qemu(kernel_image, disks, results, arguments_, part, cpus, memory):
    """The command that boots the machine. Its changes to the disks are lost."""
    command = [
        "qemu-system-x86_64", "-nodefaults", "-no-reboot", "-display", "none", "-nic", "none",
        "-machine", "q35", "-accel", "kvm", "-accel", "tcg,thread=multi", "-cpu", "max",
        "-smp", cpus, "-m", memory, "-kernel", kernel_image,
        "-append", " ".join(["root=/dev/vda", "rw", "console=ttyS0", "panic=-1", "quiet",
                             f"acceptance.parts={part}", arguments_]).strip(),
        "-serial", "stdio",
        "-device", "virtio-rng-pci", "-device", "virtio-serial-pci",
        "-chardev", f"file,id=results,path={results}",
        "-device", "virtserialport,chardev=results,name=results",
    ]
    for disk in disks:
        command += ["-drive", f"file={disk},format=raw,if=virtio,snapshot=on"]
    return [str(part) for part in command]


def records(text):
    """The complete lines that the guest has written so far."""
    return [json.loads(line) for line in text.split("\n")[:-1]]


def ext4(sandbox, tree, image, spare_mb):
    """An ext4 file system with the content of `tree`."""
    size = int(sandbox.run(["du", "-sm", "--apparent-size", tree], timeout=600)[0].split()[0])
    part = image.with_suffix(".part")
    part.unlink(missing_ok=True)
    sandbox.run(["mke2fs", "-q", "-t", "ext4", "-m", "0", "-d", tree, part,
                 f"{size * 5 // 4 + spare_mb}M"], timeout=900)
    part.rename(image)


def base_image(sandbox, work):
    """Ubuntu 24.04 with two kernels, built once for each `image_key`."""
    directory = work / f"base-{image_key()}"
    image = directory / "base.img"
    if image.exists():
        return directory, "from the cache"
    for old in work.glob("base-*"):
        shutil.rmtree(old)
    directory.mkdir(parents=True)
    tree = sandbox.dir / "base"
    sandbox.run(["mmdebstrap", "--mode=root", "--variant=minbase",
                 "--components=main,universe", f"--include={','.join(PACKAGES)}", SUITES[0], tree,
                 *(f"deb {MIRROR} {suite} main universe" for suite in SUITES)], timeout=1800)
    sandbox.run(["chroot", tree, "useradd", "--create-home", "--shell", "/bin/sh", vm_guest.USER])
    (tree / "etc/systemd/system/acceptance.service").write_text(UNIT)
    (tree / "etc/fstab").write_text("")
    (tree / "etc/hostname").write_text("acceptance\n")
    (tree / "etc/hosts").write_text("127.0.0.1 localhost acceptance\n")
    sandbox.run(["chroot", tree, "systemctl", "enable", "acceptance.service"])
    for path in (tree / "boot").glob("vmlinuz-*"):
        shutil.copy(path, directory)
    for path in (tree / "boot").iterdir():
        path.unlink()
    ext4(sandbox, tree, image, 500)
    shutil.rmtree(tree)
    return directory, "built"


def programs_image(sandbox, root, bin_dir, tests):
    """The disk with the checkout, its programs and a Rust compiler, which some
    tests start to build a plugin."""
    stage = sandbox.dir / "programs"
    tree = stage / "tree"

    def copy(source, target):
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target, follow_symlinks=True)

    listed = sandbox.run(["git", "-C", root, "ls-files", "-z"])[0].decode().split("\0")
    for name in filter(None, listed):
        if (root / name).is_file():
            copy(root / name, tree / name)
    for name in ("entangle", "entangled", "entangle-sandbox-testchild"):
        copy(bin_dir / name, tree / "target/debug" / name)
    # docs/install.md copies them from here.
    (tree / "target").joinpath("release").symlink_to("debug")
    (tree / "target/tmp").mkdir()
    example = tree / "target/native-examples/debug/entangle-native-echo"
    copy(root / "target/native-examples/debug/entangle-native-echo", example)
    for name, path in tests.items():
        copy(path, stage / "tests" / name)
    copy(example, stage / "bin/native-echo")
    copy(bin_dir / "entangle-sandbox-testchild", stage / "bin/testchild")
    # The test of the example starts cargo; the program is there already.
    (stage / "bin/cargo").write_text("#!/bin/sh\nexit 0\n")
    (stage / "bin/cargo").chmod(0o755)
    rust = Path(sandbox.run(["rustc", "--print", "sysroot"], cwd=REPO)[0].decode().strip())
    std = "lib/rustlib/x86_64-unknown-linux-gnu/lib"
    for path in [rust / "bin/rustc", *(rust / "lib").glob("*.so*"), *(rust / std).iterdir()]:
        # Without the second copy of LLVM and the sanitizers.
        if path.is_file() and not (path.parent == rust / std
                                   and re.match("libLLVM|librustc-", path.name)):
            copy(path, stage / "rust" / path.relative_to(rust))
    for path in (rust / std).with_name("bin").rglob("*"):
        if path.is_file():
            copy(path, stage / "rust" / path.relative_to(rust))
    (stage / "bin/rustc").write_text(RUSTC)
    (stage / "bin/rustc").chmod(0o755)
    (stage / "compiled").mkdir()
    source = root / "crates/entangle-runtime/tests/fixtures/limits_plugin.rs"
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    sandbox.run(["rustc", "--edition=2021", "-o", stage / "compiled" / digest, source], cwd=REPO)
    copy(Path(vm_guest.__file__), stage / "vm_guest.py")
    (stage / "options.json").write_text(json.dumps({"root": str(root)}))
    sandbox.run(["chown", "-R", "1000:1000", tree, stage / "compiled"])
    image = sandbox.dir / "programs.img"
    ext4(sandbox, stage, image, 600)
    shutil.rmtree(stage)
    return image


def boot(sandbox, report, name, base, programs, options):
    """Run one part in a machine of its own, and add its results to the report."""
    release, append, part = PARTS[name]
    if options.only:
        append = f"{append} acceptance.only={','.join(options.only)}"
    results = options.work_dir / f"{name}.jsonl"
    console = options.work_dir / f"{name}.console"
    results.write_text("")
    image = base / kernel([path.name for path in base.glob("vmlinuz-*")], release)
    command = qemu(image, [base / "base.img", programs], results, append, part, options.cpus,
                   options.memory)
    shown = 0
    end = time.monotonic() + options.timeout * 60
    with console.open("wb") as out:
        machine = sandbox.spawn(command, stdin=subprocess.DEVNULL,
                                stdout=out, stderr=out,
                                env={**os.environ, "TMPDIR": str(sandbox.dir)})
        try:
            while True:
                stopped = machine.poll() is not None
                rows = records(results.read_text())
                for row in rows[shown:]:
                    add(report, name, row)
                shown = len(rows)
                if rows and rows[-1].get("end"):
                    return
                expect(not stopped, f"{name}: the machine stopped before its last check, "
                                    f"see {console}")
                expect(time.monotonic() < end,
                       f"{name}: not finished after {options.timeout} minutes, see {results}")
                time.sleep(1)
        finally:
            sandbox.kill(machine)
            sandbox.forget(machine)


def add(report, part, row):
    if "note" in row:
        report.fact(f"{part}: {row['note']}", row["value"])
    elif "check" in row:
        if row["status"] == "FAIL":
            print(f"--- {row['check']} failed:\n{row['log']}\n{row['detail']}\n", file=sys.stderr)
        report._add(f"{part}: {row['check']}", row["status"], row["seconds"],
                    row["detail"].splitlines()[0][:300] if row["detail"] else "")


def scenario(sandbox, report, options, tests):
    built = {}

    def base():
        built["base"], how = base_image(sandbox, options.work_dir)
        return how

    def programs():
        built["programs"] = programs_image(sandbox, options.bin_dir.parents[1], options.bin_dir,
                                           tests)
        return f"{len(tests)} test programs"

    report.run("the image of the machine", base)
    report.run("the disk with the programs", programs, ["the image of the machine"])
    for name in options.part or ["tests", "unit", "ubuntu", "no-landlock"]:
        report.run(f"{name}: the machine came to its end",
                   lambda name=name: boot(sandbox, report, name, built["base"], built["programs"],
                                          options),
                   ["the disk with the programs"])


def stop(message):
    print(f"vm.py: {message}", file=sys.stderr)
    sys.exit(2)


def main():
    parser = arguments(__doc__)
    parser.add_argument("--work-dir", type=Path, default=REPO / "target/acceptance-vm",
                        help="keeps the image and the logs of the machines, and holds the "
                             "temporary files (default: target/acceptance-vm)")
    parser.add_argument("--part", action="append", choices=PARTS,
                        help="run only this part; can be repeated")
    parser.add_argument("--only", action="append", metavar="PROGRAM",
                        help="run only this test program in the parts that run tests, for "
                             "example native_limits; can be repeated")
    parser.add_argument("--cpus", type=int, default=2)
    parser.add_argument("--memory", type=int, default=MEMORY_MB, metavar="MIB")
    parser.add_argument("--timeout", type=int, default=90, metavar="MINUTES",
                        help="for one machine (default: 90)")
    options = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        stop("this script needs Linux on x86-64")
    missing = missing_tools()
    if missing:
        stop(f"this script needs: {', '.join(missing)}")
    if os.geteuid():
        stop("this script needs root: it makes a root file system")
    options.bin_dir = options.bin_dir.resolve()
    options.work_dir = options.work_dir.resolve()
    tests, missing = test_programs(options.bin_dir / "deps") \
        if (options.bin_dir / "deps").is_dir() else ({}, ["deps"])
    root = options.bin_dir.parents[1]
    missing += [str(path) for path in (
        *(options.bin_dir / name for name in ("entangle", "entangled",
                                              "entangle-sandbox-testchild")),
        root / "target/native-examples/debug/entangle-native-echo") if not path.is_file()]
    if missing:
        stop(f"missing in {options.bin_dir}: {', '.join(missing)}; docs/testing.md says how to "
             "build them")
    options.work_dir.mkdir(parents=True, exist_ok=True)
    tempfile.tempdir = str(options.work_dir)
    execute(__file__, options, lambda sandbox, report: scenario(sandbox, report, options, tests))


if __name__ == "__main__":
    main()
