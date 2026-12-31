import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import time
from unittest import mock

from support import ReleaseTest, digest
from test_ceremony import RECORD

from layout import ReleaseError, archive_names, asset_names
import promote

REPOSITORY = "owner/repo"
TAG = "v1.2.3"
COMMIT = "c" * 40
MAIN = "e" * 40
KEY = "ab" * 32

# Answers `gh api` from a directory: state.json maps paths to answers, and
# assets/<id> holds the files of the draft. A PATCH is recorded and applied; the
# file `lost` makes it fail afterwards, like a connection that breaks.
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
    (release,) = [r for r in state["repos/{REPOSITORY}/releases"] if path.endswith(f"/{{r['id']}}")]
    release["draft"] = False
    (root / "state.json").write_text(json.dumps(state))
    if (root / "lost").exists():
        sys.exit("error connecting to api.github.com")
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
            f"repos/{REPOSITORY}/git/ref/heads/main": {"object": {"type": "commit", "sha": MAIN}},
            f"repos/{REPOSITORY}/compare/{COMMIT}...{MAIN}": {"status": "ahead"},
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
        self.checked = int(time.time())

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

    def set_draft(self, published=("v1.2.2",), **changes):
        (self.root / "assets").mkdir(exist_ok=True)
        assets = []
        for number, (name, data) in enumerate(self.files.items()):
            (self.root / "assets" / str(number)).write_bytes(data)
            assets.append({"id": number, "name": name})
        self.state[f"repos/{REPOSITORY}/releases"] = [
            {"id": 7, "tag_name": TAG, "draft": True, "assets": assets,
             "html_url": "https://example.org/r", **changes},
            *({"id": 100 + number, "tag_name": tag, "draft": False, "assets": []}
              for number, tag in enumerate(published)),
        ]
        self.save()

    def refused(self, reason, step, *arguments):
        with self.assertRaisesRegex(ReleaseError, reason):
            step(REPOSITORY, TAG, *arguments)
        self.assertFalse((self.root / "patched").exists(), "the draft was published")

    def fetch(self):
        self.digest = promote.fetch(REPOSITORY, TAG, self.work, COMMIT)

    def verify(self):
        promote.verify(REPOSITORY, TAG, self.work, self.digest, self.bin / "entangle")

    def publish(self):
        """Publish the fetched draft; returns the fields that were sent, None for no request."""
        promote.publish(REPOSITORY, TAG, self.work, self.digest, self.checked)
        if not (self.root / "patched").exists():
            return None
        (patch,) = (self.root / "patched").read_text().splitlines()
        return json.loads(patch)

    def unsigned(self):
        """The draft as the tag run leaves it."""
        for name in archive_names(TAG):
            del self.files[name + ".ed25519"]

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

    def test_gate_needs_a_commit_of_main(self):
        # GitHub gives the runs of a tag named main the head_branch main.
        path = f"repos/{REPOSITORY}/compare/{COMMIT}...{MAIN}"
        for status in ("diverged", "behind"):
            self.state[path] = {"status": status}
            self.save()
            self.refused("not in the history of main", promote.gate)
        self.state[path] = {"status": "identical"}
        self.save()
        self.assertEqual(promote.gate(REPOSITORY, TAG), COMMIT)

    def test_gate_reads_annotated_and_lightweight_tags(self):
        path = f"repos/{REPOSITORY}/git/ref/tags/{TAG}"
        self.state[path] = {"object": {"type": "commit", "sha": COMMIT}}
        self.save()
        self.assertEqual(promote.gate(REPOSITORY, TAG), COMMIT)
        # cosign takes an empty commit for "any commit".
        for target in ({"type": "commit", "sha": ""}, {"type": "tree", "sha": COMMIT}):
            self.state[path] = {"object": target}
            self.save()
            self.refused("does not name a commit", promote.gate)

    def test_gate_refuses_a_version_that_is_older_than_a_published_one_of_its_line(self):
        for newer in ("v1.2.4", "v1.2.10"):
            self.set_draft(published=["v1.2.2", newer])
            self.refused(f"{newer} is published already", promote.gate)
        self.set_draft(published=["v1.2.4-rc.1", "v1.3.0", "v2.0.0", "nightly"])
        promote.gate(REPOSITORY, TAG)

    def test_gate_needs_the_tag_run(self):
        self.set_runs("release.yml", self.a_run(1, head_branch="v1.2.2"))
        self.refused("release.yml has not run", promote.gate)
        self.set_runs("release.yml", self.a_run(1, head_branch=TAG, event="workflow_dispatch"))
        self.refused("release.yml has not run", promote.gate)

    def test_gate_needs_a_completed_ceremony(self):
        self.records.write_text(RECORD.replace("production", "rehearsal"))
        self.refused("no record of a production ceremony", promote.gate)

    # presign

    def test_presign_checks_what_the_tag_run_built(self):
        self.unsigned()
        self.set_draft()
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            promote.presign(REPOSITORY, TAG, self.work)
        self.assertIn(COMMIT, printed.getvalue())
        calls = (self.root / "calls").read_text().splitlines()
        self.assertEqual(len(calls), 4)
        for name, call in zip(archive_names(TAG), calls):
            self.assertIn(f"cosign verify-blob --bundle {self.work}/assets/{name}.sigstore ", call)
            self.assertIn(f"/release.yml@refs/tags/{TAG} ", call)
            self.assertIn(f"--certificate-github-workflow-sha {COMMIT} ", call)
            self.assertIn("--certificate-github-workflow-trigger push ", call)

    def test_presign_refuses_what_the_custodians_must_not_sign(self):
        self.unsigned()
        self.set_draft()
        self.state[f"repos/{REPOSITORY}/compare/{COMMIT}...{MAIN}"] = {"status": "diverged"}
        self.save()
        self.refused("not in the history of main", promote.presign, self.work)
        self.state[f"repos/{REPOSITORY}/compare/{COMMIT}...{MAIN}"] = {"status": "ahead"}
        self.set_runs("ci.yml", self.a_run(1, conclusion="failure"))
        self.refused("ci.yml is failure", promote.presign, self.work)
        self.set_runs("ci.yml", self.a_run(1))
        self.set_draft(draft=False)
        self.refused("published already", promote.presign, self.work)
        self.files[archive_names(TAG)[0]] = b"changed after the build"
        self.set_draft()
        self.refused("does not match the archive", promote.presign, self.work)

    def test_presign_fails_with_the_cosign_bundle(self):
        self.unsigned()
        self.set_draft()
        self.program("cosign", "#!/bin/sh\nexit 1\n")
        self.refused("cosign verify-blob rejects", promote.presign, self.work)

    # fetch

    def test_fetch_needs_the_key_signatures(self):
        del self.files[archive_names(TAG)[0] + ".ed25519"]
        self.set_draft()
        self.refused("sign the archives with the release key", promote.fetch, self.work, COMMIT)

    def test_fetch_refuses_a_tag_that_moved_after_the_gate(self):
        self.refused("was moved after its checks", promote.fetch, self.work, "d" * 40)

    def test_fetch_refuses_unknown_files_and_missing_drafts(self):
        self.files["install.sh"] = b"x"
        self.set_draft()
        self.refused("unknown files install.sh", promote.fetch, self.work, COMMIT)
        del self.files["install.sh"]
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
            self.refused(f"{name} [a-z-]+ rejects", promote.verify, self.work, self.digest,
                         self.bin / "entangle")
            self.program(name, good)
        self.verify()

    def test_verify_checks_the_checksum_files(self):
        for suffix in (".sha256", ".b3"):
            name = archive_names(TAG)[0] + suffix
            good = self.files[name]
            self.files[name] = b"0" * 64 + good[64:]
            self.set_draft()
            work = self.root / f"work{suffix}"
            digest = promote.fetch(REPOSITORY, TAG, work, COMMIT)
            self.refused("does not match the archive", promote.verify, work, digest,
                         self.bin / "entangle")
            self.files[name] = good

    def test_verify_checks_the_download_and_the_recorded_fingerprint(self):
        self.fetch()
        path = self.work / "assets" / archive_names(TAG)[0]
        good = path.read_bytes()
        path.write_bytes(b"other")
        self.refused("is not the file that was downloaded", promote.verify, self.work, self.digest,
                     Path("x"))
        path.write_bytes(good)
        self.records.write_text(RECORD)
        self.refused("fingerprint", promote.verify, self.work, self.digest, Path("x"))

    def test_no_step_accepts_another_record_than_the_one_fetch_wrote(self):
        self.fetch()
        name = archive_names(TAG)[0]
        (self.work / "assets" / name).write_bytes(b"other")
        record = self.work / "draft.json"
        changed = json.loads(record.read_text())
        changed["sha256"][name] = hashlib.sha256(b"other").hexdigest()
        record.write_text(json.dumps(changed))
        reason = "is not the record that fetch wrote"
        self.refused(reason, promote.verify, self.work, self.digest, self.bin / "entangle")
        self.refused(reason, promote.publish, self.work, self.digest, self.checked)
        with self.assertRaisesRegex(ReleaseError, reason):
            promote.check(TAG, self.work, self.digest)

    # publish

    def test_publish_publishes_the_verified_draft(self):
        self.fetch()
        self.assertEqual(self.publish(), [
            "--method", "PATCH", "--field", "draft=false", "--field", "prerelease=false",
            "--raw-field", "make_latest=true", f"repos/{REPOSITORY}/releases/7"])

    def fields_sent_for(self, tag, published):
        """What publishing a draft without files sends to GitHub."""
        self.state[f"repos/{REPOSITORY}/releases"] = [
            {"id": 7, "tag_name": tag, "draft": True, "assets": []},
            *({"id": 8, "tag_name": other, "draft": False} for other in published),
        ]
        self.save()
        verified = {"release": 7, "commit": COMMIT, "sha256": {}}
        with tempfile.TemporaryDirectory(dir=self.root) as work, \
                mock.patch.object(promote, "check", lambda *_: verified), \
                mock.patch.object(promote, "tagged_commit", lambda *_: COMMIT), \
                mock.patch.object(promote, "asset_names", lambda _: set()):
            promote.publish(REPOSITORY, tag, Path(work), "", self.checked)
        sent = json.loads((self.root / "patched").read_text())
        (self.root / "patched").unlink()
        return sent

    def test_publish_marks_only_the_highest_version_as_the_latest(self):
        for published, latest in (
            ([], "true"), (["v1.1.9", "v1.2.2"], "true"), (["v2.0.0-rc.1"], "true"),
            (["v1.2.2", "v1.10.0"], "false"), (["v2.0.0"], "false"),
        ):
            sent = self.fields_sent_for(TAG, published)
            self.assertIn(f"make_latest={latest}", sent, published)
            self.assertIn("prerelease=false", sent)

    def test_publish_marks_a_version_with_a_suffix_as_a_prerelease(self):
        sent = self.fields_sent_for(f"{TAG}-rc.1", [])
        self.assertIn("prerelease=true", sent)
        self.assertIn("make_latest=false", sent)

    def test_publish_refuses_when_a_newer_version_of_the_line_became_public(self):
        self.fetch()
        self.set_draft(published=["v1.2.4"])
        self.refused("v1.2.4 is published already", promote.publish, self.work, self.digest,
                     self.checked)

    def test_publish_refuses_checks_that_are_over_a_day_old(self):
        # "Re-run failed jobs" downloads the draft again, but keeps the results of
        # `gate` and of the advisory check.
        now = int(time.time())
        self.checked = now - 24 * 60 * 60 - 60
        self.fetch()
        self.refused("over a day old", promote.publish, self.work, self.digest, self.checked)
        self.checked = now - 23 * 60 * 60
        self.assertEqual(len(self.publish()), 9)

    def test_the_age_counts_from_the_start_of_the_gate(self):
        clock = [1000.9]

        def gate(*_):
            clock[0] = 5000.0
            return COMMIT

        printed = io.StringIO()
        with mock.patch.object(sys, "argv", ["promote.py", "gate", "--tag", TAG]), \
                mock.patch.dict(promote.os.environ, GITHUB_REPOSITORY=REPOSITORY), \
                mock.patch.object(promote.time, "time", lambda: clock[0]), \
                mock.patch.object(promote, "gate", gate), contextlib.redirect_stdout(printed):
            promote.run()
        self.assertEqual(printed.getvalue(), f"commit={COMMIT}\nchecked=1000\n")

    def test_the_publish_step_needs_the_time_of_the_gate(self):
        for value in ([], ["--checked", ""]):
            errors = io.StringIO()
            with mock.patch.object(sys, "argv", ["promote.py", "publish", "--tag", TAG,
                                                 "--digest", "0" * 64, *value]), \
                    mock.patch.dict(promote.os.environ, GITHUB_REPOSITORY=REPOSITORY), \
                    contextlib.redirect_stderr(errors), self.assertRaises(SystemExit):
                promote.run()
            self.assertIn("--checked", errors.getvalue())

    def test_publishing_can_be_repeated(self):
        self.fetch()
        (self.root / "lost").touch()
        with self.assertRaisesRegex(ReleaseError, "error connecting"):
            self.publish()
        (self.root / "lost").unlink()
        # "Re-run failed jobs": the same record, a new runner.
        (self.work / "again").rename(self.root / "old")
        self.assertEqual(len(self.publish()), 9)
        # A new run reads the public release.
        self.work = self.root / "second"
        promote.gate(REPOSITORY, TAG)
        self.fetch()
        self.verify()
        self.assertEqual(len(self.publish()), 9)

    def test_repeating_refuses_a_public_release_with_other_files(self):
        self.fetch()
        self.files[archive_names(TAG)[0]] = b"replaced"
        self.set_draft(draft=False)
        self.refused("was replaced after it was verified", promote.publish, self.work, self.digest,
                     self.checked)

    def test_publish_refuses_a_draft_that_changed(self):
        self.fetch()
        name = archive_names(TAG)[1]
        good = self.files[name]
        self.files[name] = b"replaced"
        self.set_draft()
        self.refused("was replaced after it was verified", promote.publish, self.work, self.digest,
                     self.checked)
        self.files[name] = good
        self.set_draft(id=8)
        (self.work / "again").rename(self.root / "old")
        self.refused("draft was replaced", promote.publish, self.work, self.digest, self.checked)
        self.set_draft()
        self.state[f"repos/{REPOSITORY}/git/tags/a1"]["object"]["sha"] = "d" * 40
        self.save()
        self.refused("was moved", promote.publish, self.work, self.digest, self.checked)

    def test_long_lists_are_read_completely(self):
        self.assertEqual(len(asset_names(TAG)), 20)
        pages = {1: list(range(100)), 2: [100]}
        with mock.patch.object(promote, "api",
                               lambda path: pages[int(path.rsplit("page=", 1)[1])]):
            self.assertEqual(list(promote.pages("releases")), list(range(101)))
