import subprocess

from support import ReleaseTest

from layout import ReleaseError
from plan import plan, workspace_version


class Plan(ReleaseTest):
    def setUp(self):
        super().setUp()
        self.repository = self.root / "repository"
        self.repository.mkdir()
        self.set_environment(
            HOME=str(self.root), GIT_CONFIG_NOSYSTEM="1", GIT_COMMITTER_DATE="1700000000 +0100",
            GIT_AUTHOR_NAME="a", GIT_AUTHOR_EMAIL="a@example.org",
            GIT_COMMITTER_NAME="a", GIT_COMMITTER_EMAIL="a@example.org",
        )
        self.git("init", "--quiet")
        self.commit("0.1.0")

    def git(self, *arguments):
        done = subprocess.run(["git", "-C", str(self.repository), *arguments],
                              capture_output=True, text=True, check=True)
        return done.stdout.strip()

    def commit(self, version):
        (self.repository / "Cargo.toml").write_text(
            f'[workspace]\nversion = "9.9.9"\n[workspace.package]\nversion = "{version}"\n')
        self.git("add", ".")
        self.git("commit", "--quiet", "--message", version)
        return self.git("rev-parse", "HEAD")

    def test_a_tag_names_the_commit_that_is_built(self):
        commit = self.git("rev-parse", "HEAD")
        for create in (["tag", "v0.1.0"], ["tag", "--force", "-a", "-m", "x", "v0.1.0"]):
            self.git(*create)
            self.assertEqual(
                plan(self.repository, "v0.1.0"),
                {"version": "v0.1.0", "commit": commit, "epoch": "1700000000"})

    def test_a_tag_of_other_source_is_refused(self):
        self.git("tag", "v0.1.0")
        (self.repository / "more").write_text("x")
        self.git("add", ".")
        self.git("commit", "--quiet", "--message", "later")
        with self.assertRaisesRegex(ReleaseError, "is checked out"):
            plan(self.repository, "v0.1.0")

    def test_the_programs_must_report_the_tag(self):
        self.git("tag", "v0.2.0")
        with self.assertRaisesRegex(ReleaseError, "Cargo.toml says version 0.1.0"):
            plan(self.repository, "v0.2.0")

    def test_missing_and_malformed_tags_are_refused(self):
        for tag in ("v0.1.0", "main", "v0.1.0; id"):
            with self.assertRaises(ReleaseError, msg=tag):
                plan(self.repository, tag)

    def test_no_tag_gives_a_version_that_is_not_a_release(self):
        commit = self.git("rev-parse", "HEAD")
        self.assertEqual(plan(self.repository, "")["version"], f"v0.1.0-dev.{commit[:12]}")
        commit = self.commit("0.2.0-rc.1")
        self.assertEqual(plan(self.repository, "")["version"], f"v0.2.0-rc.1.dev.{commit[:12]}")

    def test_the_version_of_this_repository_can_be_read(self):
        from support import SCRIPTS

        self.assertRegex(workspace_version(SCRIPTS.parents[1]), r"^[0-9]+\.[0-9]+\.[0-9]+")
