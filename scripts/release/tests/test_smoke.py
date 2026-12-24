import io
import tarfile
from unittest import mock

from support import ReleaseTest

from layout import ReleaseError
import smoke

STEM = "entanglement-v1.2.3-x86_64-unknown-linux-gnu"
CLI = """#!/bin/sh
case "$1" in
  --version) echo "entangle 1.2.3" ;;
  init) [ "$2" = --non-interactive ] && mkdir "$HOME/.entangle" ;;
  *) exit 9 ;;
esac
"""
DAEMON = """#!/bin/sh
case "$1" in
  --version) echo "entangled 1.2.3" ;;
  run) [ -d "$HOME/.entangle" ] || exit 7
    trap 'exit 0' TERM
    touch "$HOME/.entangle/up"
    while :; do sleep 0.05; done ;;
  status) [ -e "$HOME/.entangle/up" ] ;;
esac
"""


class Smoke(ReleaseTest):
    def setUp(self):
        super().setUp()
        # The stand-ins are shell scripts, not programs of the target.
        for name, value in (("check_program", mock.DEFAULT), ("DAEMON_SECONDS", 2),
                            ("host_target", lambda: "x86_64-unknown-linux-gnu")):
            patch = mock.patch.object(smoke, name, value)
            started = patch.start()
            self.addCleanup(patch.stop)
            if name == "check_program":
                self.check_program = started

    def archive(self, cli=CLI, daemon=DAEMON, change=lambda members: None):
        members = {"": (0o755, None), "LICENSE": (0o644, "l"), "README.md": (0o644, "r"),
                   "architecture.md": (0o644, "a"), "tutorial.md": (0o644, "t"),
                   "entangle": (0o755, cli), "entangled": (0o755, daemon)}
        change(members)
        path = self.root / (STEM + ".tar.gz")
        with tarfile.open(path, "w:gz") as tar:
            for name, (mode, text) in members.items():
                info = tarfile.TarInfo(f"{STEM}/{name}".rstrip("/"))
                info.mode = mode
                if text is None:
                    info.type = tarfile.DIRTYPE
                    tar.addfile(info)
                else:
                    info.size = len(text)
                    tar.addfile(info, io.BytesIO(text.encode()))
        return path

    def test_both_programs_run(self):
        smoke.smoke(self.archive(), "v1.2.3")
        self.assertEqual([call.args[0].name for call in self.check_program.call_args_list],
                         ["entangle", "entangled"])

    def test_wrong_version_and_crash(self):
        with self.assertRaisesRegex(ReleaseError, "entangle in .* reports 'entangle 1.2.2'"):
            smoke.smoke(self.archive(cli=CLI.replace("1.2.3", "1.2.2")), "v1.2.3")
        with self.assertRaisesRegex(ReleaseError, "entangled in .* reports"):
            smoke.smoke(self.archive(daemon=DAEMON.replace("1.2.3", "1.2.2")), "v1.2.3")
        with self.assertRaisesRegex(ReleaseError, "exits with 127"):
            smoke.smoke(self.archive(cli="#!/bin/sh\nexit 127\n"), "v1.2.3")

    def test_the_daemon_must_come_up_answer_and_stop(self):
        with self.assertRaisesRegex(ReleaseError, "entangled run exits with 3"):
            smoke.smoke(self.archive(daemon=DAEMON.replace("trap", "exit 3; trap")), "v1.2.3")
        with self.assertRaisesRegex(ReleaseError, "does not answer"):
            smoke.smoke(self.archive(daemon=DAEMON.replace("touch", ": touch")), "v1.2.3")
        with self.assertRaisesRegex(ReleaseError, "exits with 4 on SIGTERM"):
            smoke.smoke(self.archive(daemon=DAEMON.replace("'exit 0'", "'exit 4'")), "v1.2.3")

    def test_unexpected_members_are_refused(self):
        changes = {
            "lacks": lambda m: m.pop("tutorial.md"),
            "unexpected member": lambda m: m.update({"../../evil": (0o644, "x")}),
            "wrong type or mode": lambda m: m.update({"entangle": (0o4755, CLI)}),
        }
        for reason, change in changes.items():
            with self.assertRaisesRegex(ReleaseError, reason):
                smoke.smoke(self.archive(change=change), "v1.2.3")
        self.assertFalse((self.root.parent / "evil").exists())

    def test_another_release_and_a_damaged_archive(self):
        with self.assertRaisesRegex(ReleaseError, "is not the archive of v1.2.4"):
            smoke.smoke(self.archive(), "v1.2.4")
        path = self.archive()
        path.write_bytes(path.read_bytes()[:200])
        with self.assertRaisesRegex(ReleaseError, "not a readable archive"):
            smoke.smoke(path, "v1.2.3")
