import hashlib
import json
from pathlib import Path
import sys
from unittest import mock

from support import ReleaseTest, digest
from test_ceremony import RECORD

from layout import ReleaseError, archive_names, asset_names
import promote

REPOSITORY = "owner/repo"
TAG = "v1.2.3"
COMMIT = "c" * 40
KEY = "ab" * 32

# Answers `gh api` from a directory: state.json maps paths to answers, and
# assets/<id> holds the files of the draft. A PATCH is recorded and applied.
GH = f"""#!{sys.executable}
import json, pathlib, sys
root = pathlib.Path(__file__).resolve().parents[1]
arguments = sys.argv[2:]
path = arguments[-1].split("?")[0]
assert sys.argv[1] == "api", sys.argv
state = json.loads((root / "state.json").read_text())
if "/releases/assets/" in path:
    assert "Accept: application/octet-stream" in arguments, arguments
    sys.stdout.buffer.write((root / "assets" / path.rsplit("/", 1)[1]).read_bytes())
elif "PATCH" in arguments:
    with (root / "patched").open("a") as log:
        log.write(json.dumps(arguments) + "\\n")
    print(json.dumps({{"draft": False, "html_url": "https://example.org/r"}}))
elif path in state:
    print(json.dumps(state[path]))
else:
    sys.exit("404 " + path)
"""


class Promote(ReleaseTest):
    def setUp(self):
        super().setUp()
        self.program("gh", GH)
        for name in ("cosign", "entangle"):
            self.program(name, f'#!/bin/sh\necho "$0 $*" >> "{self.root}/calls"\n')
        key = bytes.fromhex(KEY)
        self.records = self.root / "key-ceremony.md"
        self.records.write_text(RECORD.replace("cd" * 16, digest(key)[:32]))
        patch = mock.patch.object(promote, "RECORDS", self.records)
        patch.start()
        self.addCleanup(patch.stop)
        self.state = {
            f"repos/{REPOSITORY}/git/ref/tags/{TAG}": {"object": {"type": "tag", "sha": "a1"}},
            f"repos/{REPOSITORY}/git/tags/a1": {"object": {"type": "commit", "sha": COMMIT}},
            f"repos/{REPOSITORY}/releases": [],
        }
        self.set_runs("release.yml", self.a_run(1, head_branch=TAG))
        for check in promote.CHECKS:
            self.set_runs(check, self.a_run(1))
        self.files = {}
        for name in archive_names(TAG):
            data = f"contents of {name}".encode()
            self.files[name] = data
            self.files[name + ".sha256"] = (
                f"{hashlib.sha256(data).hexdigest()}  {name}\n".encode())
            self.files[name + ".b3"] = f"{digest(data)}  {name}\n".encode()
            self.files[name + ".sigstore"] = b"bundle"
            self.files[name + ".ed25519"] = b"signature"
        self.set_draft()
        self.work = self.root / "work"

    def a_run(self, number, **changes):
        return {
            "run_number": number, "head_sha": COMMIT, "head_branch": "main", "event": "push",
            "head_repository": {"full_name": REPOSITORY}, "status": "completed",
            "conclusion": "success", "html_url": f"https://example.org/{number}", **changes,
        }

    def save(self):
        (self.root / "state.json").write_text(json.dumps(self.state))

    def set_runs(self, workflow, *runs):
        path = f"repos/{REPOSITORY}/actions/workflows/{workflow}/runs"
        self.state[path] = {"workflow_runs": list(runs)}
        self.save()

    def set_draft(self, **changes):
        (self.root / "assets").mkdir(exist_ok=True)
        assets = []
        for number, (name, data) in enumerate(self.files.items()):
            (self.root / "assets" / str(number)).write_bytes(data)
            assets.append({"id": number, "name": name})
        self.state[f"repos/{REPOSITORY}/releases"] = [
            {"id": 7, "tag_name": TAG, "draft": True, "assets": assets, **changes},
            {"id": 6, "tag_name": "v1.2.2", "draft": False, "assets": []},
        ]
        self.save()

    def refused(self, reason, step, *arguments):
        with self.assertRaisesRegex(ReleaseError, reason):
            step(REPOSITORY, TAG, *arguments)
        self.assertFalse((self.root / "patched").exists(), "the draft was published")

    def fetch(self):
        promote.fetch(REPOSITORY, TAG, self.work, COMMIT)

    def verify(self):
        promote.verify(REPOSITORY, TAG, self.work, self.bin / "entangle")

    # gate

    def test_gate_passes_when_every_check_of_the_commit_passed(self):
        self.assertEqual(promote.gate(REPOSITORY, TAG), COMMIT)

    def test_gate_reads_the_newest_run_of_each_check(self):
        for check in promote.CHECKS:
            self.set_runs(check, self.a_run(3, event="schedule"), self.a_run(1, conclusion="failure"))
            promote.gate(REPOSITORY, TAG)
            self.set_runs(check, self.a_run(3, conclusion="failure"), self.a_run(1))
            self.refused(f"{check} is failure", promote.gate)
            self.set_runs(check, self.a_run(3, status="in_progress", conclusion=None))
            self.refused(f"{check} is in_progress", promote.gate)
            self.set_runs(check)
            self.refused(f"{check} has not run", promote.gate)
            self.set_runs(check, self.a_run(1))

    def test_gate_ignores_runs_that_say_nothing_about_the_commit_on_main(self):
        for changes in (
            {"head_sha": "d" * 40},
            {"head_branch": "feature"},
            {"event": "pull_request"},
            {"head_repository": {"full_name": "fork/repo"}},
        ):
            self.set_runs("ci.yml", self.a_run(1, **changes))
            self.refused("ci.yml has not run", promote.gate)

    def test_gate_needs_the_tag_run(self):
        self.set_runs("release.yml", self.a_run(1, head_branch="v1.2.2"))
        self.refused("release.yml has not run", promote.gate)
        self.set_runs("release.yml", self.a_run(1, head_branch=TAG, event="workflow_dispatch"))
        self.refused("release.yml has not run", promote.gate)

    def test_gate_needs_a_completed_ceremony(self):
        self.records.write_text(RECORD.replace("production", "rehearsal"))
        self.refused("no record of a production ceremony", promote.gate)

    # fetch

    def test_fetch_needs_the_key_signatures(self):
        del self.files[archive_names(TAG)[0] + ".ed25519"]
        self.set_draft()
        self.refused("sign the archives with the release key", promote.fetch, self.work, COMMIT)

    def test_fetch_refuses_a_tag_that_moved_after_the_gate(self):
        self.refused("was moved after its checks", promote.fetch, self.work, "d" * 40)

    def test_fetch_refuses_unknown_files_and_published_releases(self):
        self.files["install.sh"] = b"x"
        self.set_draft()
        self.refused("unknown files install.sh", promote.fetch, self.work, COMMIT)
        del self.files["install.sh"]
        self.set_draft(draft=False)
        self.refused("published already", promote.fetch, self.work, COMMIT)
        self.set_draft(tag_name="v9.9.9")
        self.refused("found 0", promote.fetch, self.work, COMMIT)

    # verify

    def test_verify_checks_both_signatures_of_every_archive(self):
        self.fetch()
        self.verify()
        calls = (self.root / "calls").read_text().splitlines()
        self.assertEqual(len(calls), 8)
        for name in archive_names(TAG):
            archive = self.work / "assets" / name
            self.assertIn(f"{self.bin}/entangle release verify --tag {TAG} --release-key {KEY} "
                          f"{archive}", calls)
            (cosign,) = [c for c in calls if "cosign" in c and c.endswith(str(archive))]
            for expected in (
                "--certificate-identity https://github.com/owner/repo/.github/workflows/"
                f"release.yml@refs/tags/{TAG} ",
                f"--certificate-github-workflow-sha {COMMIT} ",
                f"--bundle {archive}.sigstore ",
            ):
                self.assertIn(expected, cosign)

    def test_verify_fails_with_either_signature(self):
        self.fetch()
        for name in ("entangle", "cosign"):
            good = (self.bin / name).read_text()
            self.program(name, "#!/bin/sh\nexit 1\n")
            self.refused(f"{name} [a-z-]+ rejects", promote.verify, self.work, self.bin / "entangle")
            self.program(name, good)
        self.verify()

    def test_verify_checks_the_checksum_files(self):
        for suffix in (".sha256", ".b3"):
            name = archive_names(TAG)[0] + suffix
            good = self.files[name]
            self.files[name] = b"0" * 64 + good[64:]
            self.set_draft()
            work = self.root / f"work{suffix}"
            promote.fetch(REPOSITORY, TAG, work, COMMIT)
            self.refused("does not match the archive", promote.verify, work, self.bin / "entangle")
            self.files[name] = good

    def test_verify_checks_the_download_and_the_recorded_fingerprint(self):
        self.fetch()
        path = self.work / "assets" / archive_names(TAG)[0]
        good = path.read_bytes()
        path.write_bytes(b"other")
        self.refused("is not the file that was downloaded", promote.verify, self.work, Path("x"))
        path.write_bytes(good)
        self.records.write_text(RECORD)
        self.refused("fingerprint", promote.verify, self.work, Path("x"))

    # publish

    def test_publish_publishes_the_verified_draft(self):
        self.fetch()
        promote.publish(REPOSITORY, TAG, self.work)
        (patch,) = (self.root / "patched").read_text().splitlines()
        self.assertEqual(json.loads(patch), [
            "--method", "PATCH", "--field", "draft=false", f"repos/{REPOSITORY}/releases/7"])

    def test_publish_refuses_a_draft_that_changed(self):
        self.fetch()
        name = archive_names(TAG)[1]
        good = self.files[name]
        self.files[name] = b"replaced"
        self.set_draft()
        self.refused("was replaced after it was verified", promote.publish, self.work)
        self.files[name] = good
        self.set_draft(id=8)
        (self.work / "again").rename(self.root / "old")
        self.refused("draft was replaced", promote.publish, self.work)
        self.set_draft()
        self.state[f"repos/{REPOSITORY}/git/tags/a1"]["object"]["sha"] = "d" * 40
        self.save()
        self.refused("was moved", promote.publish, self.work)

    def test_long_lists_are_read_completely(self):
        self.assertEqual(len(asset_names(TAG)), 20)
        pages = {1: list(range(100)), 2: [100]}
        with mock.patch.object(promote, "api",
                               lambda path: pages[int(path.rsplit("page=", 1)[1])]):
            self.assertEqual(list(promote.pages("releases")), list(range(101)))
