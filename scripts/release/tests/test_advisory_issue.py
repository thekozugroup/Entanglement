import json
import sys

from support import ReleaseTest

import advisory_issue

REPOSITORY = "owner/repo"
BOT = {"login": "github-actions[bot]"}

# From cargo-deny 0.20.2 with colours, as the log of a job has it, shortened.
VULNERABILITY = """\
2026-12-31T05:44:01.0000000Z \x1b[0m\x1b[1m\x1b[38;5;9merror[vulnerability]\x1b[0m\x1b[1m: Some title\x1b[0m
2026-12-31T05:44:01.0000000Z \x1b[0m\x1b[36m33\x1b[0m \x1b[0m\x1b[36m│\x1b[0m \x1b[0m\x1b[31mserde_json 1.0.151 registry+https://github.com/rust-lang/crates.io-index\x1b[0m
2026-12-31T05:44:01.0000000Z    \x1b[0m\x1b[36m├\x1b[0m ID: {id}
2026-12-31T05:44:01.0000000Z    \x1b[0m\x1b[36m├\x1b[0m See also RUSTSEC-2020-0001.
"""
YANKED = """\
2026-12-31T05:44:01.0000000Z \x1b[0m\x1b[1m\x1b[38;5;9merror[yanked]\x1b[0m\x1b[1m: detected yanked crate (try `cargo update -p serde`)\x1b[0m
2026-12-31T05:44:01.0000000Z \x1b[0m\x1b[36m30\x1b[0m \x1b[0m\x1b[36m│\x1b[0m \x1b[0m\x1b[31mserde 1.0.229 registry+https://github.com/rust-lang/crates.io-index\x1b[0m
"""

# Answers `gh api` from state.json and applies a POST to it.
GH = f"""#!{sys.executable}
import json, pathlib, sys
state_file = pathlib.Path(__file__).resolve().parents[1] / "state.json"
state = json.loads(state_file.read_text())
arguments = sys.argv[2:]
path = arguments[-1].split("?")[0].removeprefix("repos/{REPOSITORY}/")
if "POST" in arguments:
    fields = dict(a.split("=", 1) for a in arguments if "=" in a and "?" not in a)
    new = {{"user": {json.dumps(BOT)}, "body": fields["body"], "html_url": "https://example.org"}}
    if path == "issues":
        assert fields["labels[]"] == "advisory" and fields["title"], fields
        new["number"] = len(state["issues"]) + 1
        state[f"issues/{{new['number']}}/comments"] = []
    state[path].append(new)
    state_file.write_text(json.dumps(state))
    print(json.dumps(new))
elif path.endswith("/logs"):
    if path not in state:
        sys.exit("410")
    print(state[path])
else:
    print(json.dumps({{"jobs": state["jobs"]}} if path.endswith("/jobs") else state[path]))
"""


class AdvisoryIssue(ReleaseTest):
    def setUp(self):
        super().setUp()
        self.program("gh", GH)
        self.write({"issues": [], "jobs": []})

    def read(self):
        return json.loads((self.root / "state.json").read_text())

    def write(self, state):
        (self.root / "state.json").write_text(json.dumps(state))

    def report(self, *logs):
        """A daily run whose jobs failed with these logs."""
        state = self.read()
        state["jobs"] = [{"id": 99, "name": "audit / advisories (.)", "conclusion": "success"}]
        for number, log in enumerate(logs):
            name = f"audit / advisories (plugins/p{number})"
            state["jobs"].append({"id": number, "name": name, "conclusion": "failure"})
            state.pop(f"actions/jobs/{number}/logs", None)
            if log is not None:
                state[f"actions/jobs/{number}/logs"] = log
        self.write(state)
        advisory_issue.report(REPOSITORY, "5")
        state = self.read()
        return [text["body"] for text in state["issues"] + state.get("issues/1/comments", [])]

    def test_the_log_names_advisories_and_yanked_versions(self):
        log = VULNERABILITY.format(id="RUSTSEC-2026-0001") + YANKED
        self.assertEqual(advisory_issue.findings(log),
                         {"RUSTSEC-2026-0001", "yanked: serde 1.0.229"})
        self.assertEqual(advisory_issue.findings("advisories ok"), set())

    def test_an_open_issue_does_not_hide_a_later_finding(self):
        first = VULNERABILITY.format(id="RUSTSEC-2026-0001")
        (issue,) = self.report(first, first)
        self.assertIn("- RUSTSEC-2026-0001 (in audit / advisories (plugins/p0), "
                      "audit / advisories (plugins/p1))\n", issue)
        self.assertIn("https://github.com/owner/repo/actions/runs/5", issue)
        # The same finding on the next day adds nothing.
        self.assertEqual(self.report(first), [issue])
        # A new one adds a comment that names only what is new, once.
        texts = self.report(first + VULNERABILITY.format(id="RUSTSEC-2026-0002"), YANKED)
        self.assertEqual(len(texts), 2)
        self.assertIn("- RUSTSEC-2026-0002 (in ", texts[1])
        self.assertIn("- yanked: serde 1.0.229 (in ", texts[1])
        self.assertNotIn("RUSTSEC-2026-0001", texts[1])
        self.assertEqual(self.report(VULNERABILITY.format(id="RUSTSEC-2026-0002"), YANKED), texts)

    def test_only_the_text_of_the_workflow_counts_as_listed(self):
        first = VULNERABILITY.format(id="RUSTSEC-2026-0001")
        self.report(first)
        state = self.read()
        state["issues/1/comments"] = [
            {"user": {"login": "someone"}, "body": "- RUSTSEC-2026-0002 (in x)"}]
        self.write(state)
        self.assertEqual(len(self.report(VULNERABILITY.format(id="RUSTSEC-2026-0002"))), 3)

    def test_a_failure_without_a_known_reason_is_reported_once(self):
        for log in ("error: lockfile needs an update", None):
            self.write({"issues": [], "jobs": []})
            texts = self.report(log)
            self.assertIn("- failed without naming an advisory (in ", texts[0])
            self.assertEqual(self.report(log), texts)
