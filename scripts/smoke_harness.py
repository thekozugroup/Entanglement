"""Shared parts of the smoke scripts.

A `Sandbox` owns a temporary directory and every process started in it, and
removes both when it is left, also on SIGINT, SIGTERM and SIGHUP (SIGKILL
cannot be caught). A `Report` records one line per check.
"""

import contextlib
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

REPO = Path(__file__).resolve().parents[1]
STOP_SIGNALS = tuple(
    getattr(signal, name) for name in ("SIGINT", "SIGTERM", "SIGHUP") if hasattr(signal, name)
)


class Interrupted(BaseException):
    """A stop signal arrived. Not an Exception: a check must not record it as
    its own failure and carry on."""

    def __init__(self, signum):
        super().__init__(signum)
        self.signum = signum


class CheckFailed(Exception):
    pass


class NotCovered(Exception):
    """Raised by a check that this host cannot run. The message says why."""


def expect(condition, message):
    if not condition:
        raise CheckFailed(message)


class CommandFailed(CheckFailed):
    def __init__(self, argv, why, stdout=b"", stderr=b""):
        self.stdout = stdout.decode(errors="replace")
        self.stderr = stderr.decode(errors="replace")
        shown = " ".join([Path(str(argv[0])).name, *(str(arg) for arg in argv[1:])])
        tail = "\n".join((self.stdout + self.stderr).strip().splitlines()[-25:])
        reason = next((line for line in self.stderr.splitlines() if line.startswith("error:")), why)
        super().__init__(f"{reason}\n  command: {shown}\n  {why}\n{tail}")


class Report:
    """The checks that ran, in order."""

    def __init__(self, progress=None):
        self.rows = []
        self.progress = progress or sys.stderr
        # Daemon logs. What a check adds to them is printed when it fails.
        self.logs = []

    def passed(self, name):
        return any(row[0] == name and row[1] == "PASS" for row in self.rows)

    def run(self, name, action, needs=()):
        """Run one check. `action` returns an optional detail for the table and
        raises to fail. A check whose `needs` did not pass is not run."""
        missing = [need for need in needs if not self.passed(need)]
        if missing:
            self._add(name, "SKIP", 0.0, f"needs: {missing[0]}")
            return False
        start = time.monotonic()
        marks = [(log, log.stat().st_size if log.exists() else 0) for log in self.logs]
        try:
            detail = action() or ""
        except NotCovered as why:
            self._add(name, "NONE", time.monotonic() - start, str(why))
            return False
        except Interrupted:
            self._add(name, "STOP", time.monotonic() - start, "interrupted")
            raise
        except Exception as error:  # every failure is a table line, not a traceback
            text = str(error) or type(error).__name__
            self._add(name, "FAIL", time.monotonic() - start, text.splitlines()[0][:160])
            print(f"--- {name} failed:\n{text}\n", file=self.progress, flush=True)
            for log, offset in marks:
                added = _added_lines(log, offset)
                if added:
                    header = f"--- {log.parent.name}: daemon log during this check:"
                    print(f"{header}\n{added}\n", file=self.progress, flush=True)
            return False
        self._add(name, "PASS", time.monotonic() - start, detail)
        return True

    def _add(self, name, status, seconds, detail):
        self.rows.append((name, status, seconds, detail))
        print(f"{status}  {name}", file=self.progress, flush=True)

    def ok(self):
        """Something passed, and nothing failed or was skipped. NONE rows name
        what this host cannot check and do not count."""
        statuses = {row[1] for row in self.rows}
        return "PASS" in statuses and statuses <= {"PASS", "NONE"}

    def table(self):
        width = max((len(row[0]) for row in self.rows), default=5)
        lines = [f"{'RESULT':<6}  {'TIME':>7}  {'CHECK':<{width}}  DETAIL"]
        for name, status, seconds, detail in self.rows:
            lines.append(f"{status:<6}  {seconds:6.1f}s  {name:<{width}}  {detail}".rstrip())
        counts = {}
        for row in self.rows:
            counts[row[1]] = counts.get(row[1], 0) + 1
        total = ", ".join(f"{count} {status}" for status, count in sorted(counts.items()))
        lines.append(f"{len(self.rows)} checks: {total or 'none ran'}")
        return "\n".join(lines)


def _added_lines(log, offset, lines=200):
    """The last `lines` of what `log` got after its first `offset` bytes."""
    if not log.exists():
        return ""
    with log.open("rb") as file:
        file.seek(offset)
        text = file.read().decode(errors="replace")
    return "\n".join(text.splitlines()[-lines:])


class Sandbox:
    """A temporary directory and the processes working in it."""

    def __init__(self, prefix="entangle-smoke-", keep=False):
        self.prefix = prefix
        self.keep = keep
        self.dir = None
        self._procs = []
        self._cleanups = []
        self._handlers = {}
        self._holding = 0
        self._pending = None

    def __enter__(self):
        for signum in STOP_SIGNALS:
            # An ignored signal stays ignored (`nohup`, background jobs).
            if signal.getsignal(signum) != signal.SIG_IGN:
                self._handlers[signum] = signal.signal(signum, self._on_signal)
        try:
            with self._held():
                self.dir = Path(tempfile.mkdtemp(prefix=self.prefix))
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(self, *_):
        self.close()
        return False

    def _on_signal(self, signum, _frame):
        if self._holding:
            self._pending = signum
        else:
            self._raise(signum)

    def _raise(self, signum):
        # A second Ctrl-C must not cut the clean-up short.
        for handled in self._handlers:
            signal.signal(handled, signal.SIG_IGN)
        raise Interrupted(signum)

    @contextlib.contextmanager
    def _held(self):
        """Delay a stop signal while something is created and not yet recorded."""
        self._holding += 1
        try:
            yield
        finally:
            self._holding -= 1
            if not self._holding and self._pending is not None:
                signum, self._pending = self._pending, None
                self._raise(signum)

    def on_cleanup(self, action):
        self._cleanups.append(action)

    def spawn(self, argv, **kwargs):
        """Start a process in its own process group, so that it and everything
        it starts can be stopped together."""
        with self._held():
            proc = subprocess.Popen([str(arg) for arg in argv], start_new_session=True, **kwargs)
            self._procs.append(proc)
        return proc

    def run(self, argv, env=None, timeout=60, cwd=None):
        """Run a command to its end and return (stdout, stderr)."""
        with (
            tempfile.TemporaryFile(dir=self.dir) as out,
            tempfile.TemporaryFile(dir=self.dir) as err,
        ):
            proc = self.spawn(
                argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL, stdout=out, stderr=err
            )
            why = None
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.kill(proc)
                why = f"timed out after {timeout}s"
            self.forget(proc)
            out.seek(0)
            err.seek(0)
            stdout, stderr = out.read(), err.read()
        if why is None and proc.returncode:
            why = f"exit status {proc.returncode}"
        if why:
            raise CommandFailed(argv, why, stdout, stderr)
        return stdout, stderr

    def forget(self, proc):
        if proc in self._procs:
            self._procs.remove(proc)

    def kill(self, proc, grace=5):
        """Stop a process group: SIGTERM, then SIGKILL for what is left."""
        _signal_group(proc, signal.SIGTERM)
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=grace)
        _signal_group(proc, signal.SIGKILL)
        proc.wait()

    def stop(self, proc, timeout=20):
        """Ask one process to stop and return its exit status."""
        proc.terminate()
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.kill(proc, grace=0)
            self.forget(proc)
            raise CheckFailed(f"did not stop within {timeout}s of SIGTERM") from None
        self.forget(proc)
        return proc.returncode

    def close(self):
        for signum in self._handlers:
            signal.signal(signum, signal.SIG_IGN)
        try:
            while self._procs:
                self.kill(self._procs.pop())
            while self._cleanups:
                try:
                    self._cleanups.pop()()
                except Exception as error:
                    print(f"clean-up failed: {error}", file=sys.stderr)
            if self.dir is not None:
                if self.keep:
                    print(f"kept {self.dir}", file=sys.stderr)
                else:
                    shutil.rmtree(self.dir, ignore_errors=True)
        finally:
            for signum, handler in self._handlers.items():
                signal.signal(signum, handler)
            self._handlers = {}


def _signal_group(proc, signum):
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, signum)


def clean_env(environ=None):
    """The environment for the programs under test: no ENTANGLE_* settings of
    the caller, and the Rust installation still found after HOME changes."""
    environ = dict(os.environ if environ is None else environ)
    env = {key: value for key, value in environ.items() if not key.startswith("ENTANGLE_")}
    home = Path(environ.get("HOME") or Path.home())
    env.setdefault("CARGO_HOME", str(home / ".cargo"))
    env.setdefault("RUSTUP_HOME", str(home / ".rustup"))
    return env


def cargo_target_dir(environ=None):
    """Where `cargo build` in this repository writes, unless a cargo
    configuration file says otherwise."""
    environ = os.environ if environ is None else environ
    return Path(environ.get("CARGO_TARGET_DIR") or REPO / "target")


def binaries(bin_dir):
    """The `entangle` and `entangled` executables in `bin_dir`."""
    found = tuple((Path(bin_dir) / name).resolve() for name in ("entangle", "entangled"))
    missing = [str(path) for path in found if not os.access(path, os.X_OK)]
    if missing:
        raise SystemExit(
            f"missing: {', '.join(missing)}\n"
            "build them with: cargo build --locked -p entangle-cli -p entangle-bin\n"
            "or name the directory that has them with --bin-dir"
        )
    return found


# `sun_path` holds 108 bytes on Linux and 104 on macOS, with the final zero.
SOCKET_PATH_MAX = 107 if sys.platform == "linux" else 103


def free_udp_port():
    """A loopback port that was free a moment ago."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reservation:
        reservation.bind(("127.0.0.1", 0))
        return reservation.getsockname()[1]


class Node:
    """One profile (its own HOME) and, if started, its daemon."""

    def __init__(self, sandbox, name, bins, env):
        self.sandbox = sandbox
        self.name = name
        self.entangle, self.entangled = bins
        self.home = sandbox.dir / name
        self.state = self.home / ".entangle"
        # Said here, before anything is built: the daemon would fail to bind.
        if len(os.fsencode(self.state / "sock")) > SOCKET_PATH_MAX:
            raise SystemExit(
                f"the daemon socket {self.state / 'sock'} is longer than {SOCKET_PATH_MAX} "
                "bytes, the limit of a Unix socket path: set TMPDIR to a shorter directory"
            )
        self.home.mkdir()
        self.env = {**env, "HOME": str(self.home)}
        self.log = self.home / "entangled.log"
        self.daemon = None

    def cli(self, *args, timeout=60, env=None):
        env = {**self.env, **(env or {})}
        return self.sandbox.run(
            [self.entangle, *args], env=env, timeout=timeout, cwd=self.home
        )[0]

    def configure(self, text):
        (self.state / "config.toml").write_text(text, encoding="utf-8")

    def start_daemon(self, timeout=60):
        with self.log.open("ab") as log:
            self.daemon = self.sandbox.spawn(
                [self.entangled, "run"],
                env=self.env,
                cwd=self.home,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
            )
        sock = self.state / "sock"
        deadline = time.monotonic() + timeout
        while not sock.is_socket():
            if self.daemon.poll() is not None:
                raise CheckFailed(f"entangled exited at start\n{self.log_tail()}")
            if time.monotonic() >= deadline:
                raise CheckFailed(f"no socket after {timeout}s\n{self.log_tail()}")
            time.sleep(0.05)

    def stop_daemon(self):
        """Stop the daemon; it must exit with status 0 and remove its socket."""
        expect(self.daemon.poll() is None, f"entangled had exited\n{self.log_tail()}")
        status = self.sandbox.stop(self.daemon)
        expect(status == 0, f"entangled exited with {status}\n{self.log_tail()}")
        expect(not (self.state / "sock").exists(), "the socket is still there")

    def log_tail(self, lines=30):
        if not self.log.exists():
            return ""
        return "\n".join(self.log.read_text(errors="replace").splitlines()[-lines:])


def pair(first, second, timeout=60):
    """Pair two profiles through the copy-paste channel of `entangle pair`, so
    that each holds the other's key and capability token. Both processes stay
    up while the four blobs are exchanged. `first` shows the code. It has no
    terminal, so `--yes` agrees for its user; `second` agrees with the code."""
    sandbox = first.sandbox
    work = sandbox.dir / f"pairing-{first.name}-{second.name}"
    work.mkdir()
    request, accept, finalize, grant = (
        work / name for name in ("request", "accept", "finalize", "grant")
    )

    def start(node, log, *args):
        with log.open("wb") as err:
            return sandbox.spawn(
                [node.entangle, "pair", "--manual", "--display-name", node.name, *args],
                env=node.env,
                cwd=node.home,
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=err,
            )

    def until(ready, proc, log):
        deadline = time.monotonic() + timeout
        while True:
            value = ready()
            if value:
                return value
            if proc.poll() is not None or time.monotonic() >= deadline:
                raise CheckFailed(f"pairing stalled\n{log.read_text(errors='replace')}")
            time.sleep(0.05)

    def content(path):
        return path.read_text().strip() if path.exists() else ""

    def answer(proc, blob):
        proc.stdin.write((blob + "\n").encode())
        proc.stdin.flush()

    def end(proc, log):
        proc.stdin.close()
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            raise CheckFailed(f"pairing stalled\n{log.read_text(errors='replace')}") from None
        sandbox.forget(proc)
        expect(proc.returncode == 0, f"pairing failed\n{log.read_text(errors='replace')}")

    first_log, second_log = work / "first.log", work / "second.log"
    initiator = start(
        first,
        first_log,
        "--yes",
        "--emit-request-file",
        str(request),
        "--emit-finalize-file",
        str(finalize),
    )

    def shown_code():
        for line in first_log.read_text(errors="replace").splitlines():
            if line.startswith("Code:") and content(request):
                return line.split()[1]
        return None

    code = until(shown_code, initiator, first_log)
    responder = start(
        second,
        second_log,
        "--responder",
        "--request-file",
        str(request),
        "--emit-accept-file",
        str(accept),
        "--emit-grant-file",
        str(grant),
        "--code",
        code,
    )
    answer(initiator, until(lambda: content(accept), responder, second_log))
    answer(responder, until(lambda: content(finalize), initiator, first_log))
    end(responder, second_log)
    # Written before the responder ended.
    answer(initiator, content(grant))
    end(initiator, first_log)
