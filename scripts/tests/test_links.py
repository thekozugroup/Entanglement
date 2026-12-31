#!/usr/bin/env python3
"""scripts/check-links.py: one small repository for each rule, and this one."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "check-links.py"
OWN = "https://github.com/thekozugroup/Entanglement"

SUMMARY = re.compile(r"(\d+) files, (\d+) links checked, (\d+) links to other places not checked")
NOTE = re.compile(r"(.+): not read, because git does not track it \(git add\)")

# Each case: name, files (a text is dedented), problem lines, links checked,
# links to other places.
CASES = [
    (
        "relative links and images have a tracked target",
        {
            "docs/a.md": """\
                [file](b.md) [up](../top.md) [directory](sub) [slash](sub/)
                [from the top](/top.md) [query](b.md?plain=1) ![image](sub/p.png)
                [missing](c.md)
                ![missing](sub/q.png)
                """,
            "docs/b.md": "",
            "docs/sub/p.png": "",
            "top.md": "[root](.)\n",
        },
        [
            "docs/a.md:3: link `c.md`: `docs/c.md` is not a tracked file or directory",
            "docs/a.md:4: link `sub/q.png`: `docs/sub/q.png` is not a tracked file or directory",
        ],
        10,
        0,
    ),
    (
        "upper and lower case match exactly",
        {"a.md": "[x](Docs/b.md)\n[y](docs/B.md)\n", "docs/b.md": ""},
        [
            "a.md:1: link `Docs/b.md`: `Docs/b.md` differs in upper and lower case from `docs/b.md`",
            "a.md:2: link `docs/B.md`: `docs/B.md` differs in upper and lower case from `docs/b.md`",
        ],
        2,
        0,
    ),
    (
        "a link does not leave the repository",
        {"docs/a.md": "[x](../../other)\n[y](..)\n[z](../../a.md)\n"},
        [
            "docs/a.md:1: link `../../other` leaves the repository",
            "docs/a.md:3: link `../../a.md` leaves the repository",
        ],
        3,
        0,
    ),
    (
        "a file is not a directory",
        {"a.md": "[x](b.md/)\n", "b.md": ""},
        ["a.md:1: link `b.md/`: `b.md` is a file, not a directory"],
        1,
        0,
    ),
    (
        "anchors of headings",
        {
            "a.md": """\
                # The `entangle init` command: §1, step 2!
                ## Twice
                ## Twice
                ## Twice-1
                ## A [link](b.md) and ![an image](p.png) <em>here</em> ##
                ## snake_case, _emphasis_ and **bold** `__x__`
                Underlined
                ----------
                > ## Quoted &amp; escaped\\_
                - ## In a list

                [a](#the-entangle-init-command-1-step-2) [b](#twice) [c](#twice-1)
                [d](#twice-1-1) [e](#a-link-and--here) [f](#snake_case-emphasis-and-bold-__x__)
                [g](#underlined) [h](#quoted--escaped_) [i](#in-a-list) [j](b.md#über-uns)
                [k](b.md#%C3%BCber-uns) [l](d#title) [m](p.png#L1) [n](#)
                [o](#Twice)
                [p](#twice-2)
                [q](b.md#twice)
                [r](e#title)

                One dash
                -
                [s](#one-dash)
                """,
            "b.md": "# Über uns\n",
            "d/README.md": "# Title\n",
            "e/x": "",
            "p.png": "",
        },
        [
            "a.md:16: link `#Twice`: `a.md` has no anchor `#Twice`",
            "a.md:17: link `#twice-2`: `a.md` has no anchor `#twice-2`",
            "a.md:18: link `b.md#twice`: `b.md` has no anchor `#twice`",
            "a.md:19: link `e#title`: `e` has no README.md that could hold the anchor",
        ],
        21,
        0,
    ),
    (
        "explicit anchors count",
        {
            "a.md": """\
                <a id="One"></a>
                <a name='two'></a>

                [1](#One) [2](#two)
                [3](#one)
                <!-- <a id="hidden"></a> -->
                `<a id="code"></a>`
                [4](#hidden) [5](#code)
                """,
        },
        [
            "a.md:5: link `#one`: `a.md` has no anchor `#one`",
            "a.md:8: link `#code`: `a.md` has no anchor `#code`",
            "a.md:8: link `#hidden`: `a.md` has no anchor `#hidden`",
        ],
        5,
        0,
    ),
    (
        "links to this repository on GitHub",
        {
            "a.md": f"""\
                [1]({OWN}/blob/main/docs/b.md) [2]({OWN.lower()}/tree/main/docs/)
                [3]({OWN.upper().replace("HTTPS", "https")}/BLOB/main/docs/b.md#title)
                [4]({OWN}/tree/main) <{OWN}/blob/main/docs/b.md>
                See {OWN}/blob/main/docs/b.md, or ({OWN}/tree/main/docs).
                [5]({OWN}/blob/main/docs/c.md)
                <{OWN}/blob/main/Docs/b.md>
                Gone: {OWN}/tree/dev/old.
                [6]({OWN}/blob/main/docs/b.md#other)
                [other places]({OWN}/releases) [a commit]({OWN}/blob/{"0" * 40}/gone)
                [a site](https://example.com/x.md) <mailto:a@example.com> <b@example.com>
                """,
            "docs/b.md": "# Title\n",
        },
        [
            f"a.md:5: link `{OWN}/blob/main/docs/c.md`: "
            "`docs/c.md` is not a tracked file or directory",
            f"a.md:6: link `{OWN}/blob/main/Docs/b.md`: "
            "`Docs/b.md` differs in upper and lower case from `docs/b.md`",
            f"a.md:7: link `{OWN}/tree/dev/old`: `old` is not a tracked file or directory",
            f"a.md:8: link `{OWN}/blob/main/docs/b.md#other`: "
            "`docs/b.md` has no anchor `#other`",
        ],
        11,
        4,
    ),
    (
        "titles, angle brackets, percent signs, brackets and parentheses",
        {
            "a.md": """\
                [1](<with space.md>) [2](with%20space.md) [3](b.md "a title") [4](b.md 'x')
                [![image](p(1).png)](b.md) [5 [nested] `]`](b.md (title))
                [6](p\\(1\\).png) [a label over
                two lines](
                  missing.md
                  "title")
                [7](<no such.md> "title")
                \\[not a link](no.md) [not a link] (no.md) [not](a link.md)
                """,
            "with space.md": "",
            "b.md": "",
            "p(1).png": "",
        },
        [
            "a.md:4: link `missing.md`: `missing.md` is not a tracked file or directory",
            "a.md:7: link `no such.md`: `no such.md` is not a tracked file or directory",
        ],
        10,
        0,
    ),
    (
        "reference links",
        {
            "a.md": """\
                [one][B] [two][] [two] [undefined shortcut] [three][none]
                [four][]

                [b]: b.md "title"
                [Two]: <b.md>
                [unused]:
                    missing.md
                [^1]: a footnote, [five](gone.md)
                """,
            "b.md": "",
        },
        [
            "a.md:1: reference `[none]` is not defined",
            "a.md:2: reference `[four]` is not defined",
            "a.md:6: link `missing.md`: `missing.md` is not a tracked file or directory",
            "a.md:8: link `gone.md`: `gone.md` is not a tracked file or directory",
        ],
        6,
        0,
    ),
    (
        "HTML links and images",
        {
            "a.md": """\
                <p align="center">
                  <a href="b.md"><img src='p.png' alt="x"></a>
                  <A HREF=missing.md>x</A>
                  <img
                    src="missing.png">
                </p>
                """,
            "b.md": "",
            "p.png": "",
        },
        [
            "a.md:3: link `missing.md`: `missing.md` is not a tracked file or directory",
            "a.md:4: link `missing.png`: `missing.png` is not a tracked file or directory",
        ],
        4,
        0,
    ),
    (
        "code and comments hold no links",
        {
            "a.md": """\
                ---
                about: [front](matter.md)
                ---
                ```sh
                [a](no.md)
                ```
                ~~~~
                ~~~
                [b](no.md)
                ~~~~

                    [c](no.md)

                `[d](no.md)` ``a ` [e](no.md)`` `over
                [f](no.md) lines`
                <!-- [g](no.md) -->  text <!-- over
                [h](no.md) -->
                <!--

                [i](no.md)
                -->
                - item

                  ```
                  [j](no.md)
                  ```

                      [k](no.md)

                > ```
                > [l](no.md)
                > ```

                | a ` | b |
                |-----|---|
                | ` x | [m](gone.md) |
                - item

                  continued [n](gone.md)

                      [o](no.md)
                paragraph
                    [p](gone.md) is a continuation line
                > ```
                [q](gone.md) after the quote that opened a block
                ```
                [r](no.md)
                ```

                The year `of
                2026. [s](no.md)` in code.
                """,
        },
        [
            "a.md:36: link `gone.md`: `gone.md` is not a tracked file or directory",
            "a.md:39: link `gone.md`: `gone.md` is not a tracked file or directory",
            "a.md:43: link `gone.md`: `gone.md` is not a tracked file or directory",
            "a.md:45: link `gone.md`: `gone.md` is not a tracked file or directory",
        ],
        4,
        0,
    ),
    (
        "headings in code are no anchors",
        {"a.md": "```\n# one\n```\n\n    # two\n\n<!--\n# three\n-->\n[](#one) [](#two) [](#three)\n"},
        [
            "a.md:10: link `#one`: `a.md` has no anchor `#one`",
            "a.md:10: link `#three`: `a.md` has no anchor `#three`",
            "a.md:10: link `#two`: `a.md` has no anchor `#two`",
        ],
        3,
        0,
    ),
    (
        "problems are sorted by file and line; test data is not read",
        {
            "b.md": "[x](no)\n",
            "a.md": "\n[x](no)\n\n\n\n\n\n\n\n[y](no)\n",
            "tests/fixtures/README.md": "[x](no)\n",
            "vendor/x/README.md": "[x](no)\n",
        },
        [
            "a.md:2: link `no`: `no` is not a tracked file or directory",
            "a.md:10: link `no`: `no` is not a tracked file or directory",
            "b.md:1: link `no`: `no` is not a tracked file or directory",
        ],
        3,
        0,
    ),
]


class Links(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="entangle links ")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.env = {"HOME": str(self.work), "PATH": os.environ["PATH"]}

    def repository(self, name, files):
        root = self.work / name
        for path, text in files.items():
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_text(textwrap.dedent(text), encoding="utf-8")
        self.git(root, "init", "--quiet")
        self.git(root, "add", "--all")
        return root

    def git(self, root, *arguments):
        subprocess.run(["git", "-C", str(root), *arguments], env=self.env, check=True, timeout=60)

    def python(self, *arguments, **env):
        return subprocess.run(
            [sys.executable, *arguments],
            env=self.env | env,
            capture_output=True,
            encoding="utf-8",
            timeout=120,
        )

    def run_script(self, *arguments):
        """Return (exit status, problem lines, links checked, other links).
        `self.unread` gets the files that the script named as not read."""
        result = self.python(str(SCRIPT), *arguments)
        notes = [NOTE.fullmatch(line) for line in result.stderr.splitlines()]
        self.assertNotIn(None, notes, result.stderr)
        self.unread = [note[1] for note in notes]
        *problems, last = result.stdout.splitlines()
        summary = SUMMARY.fullmatch(last)
        self.assertIsNotNone(summary, result.stdout)
        return result.returncode, problems, int(summary[2]), int(summary[3])

    def test_rules(self):
        for number, (name, files, problems, checked, external) in enumerate(CASES):
            with self.subTest(name):
                root = self.repository(str(number), files)
                status = 1 if problems else 0
                self.assertEqual(self.run_script(str(root)), (status, problems, checked, external))
                self.assertEqual(self.unread, [])

    def test_an_untracked_file_is_no_target_and_is_named_as_not_read(self):
        root = self.repository("r", {"a.md": "[x](b.md)\n", ".gitignore": "ignored.md\n"})
        for path in ["b.md", "new/c.md", "ignored.md", "vendor/d.md", "e.txt"]:
            (root / path).parent.mkdir(exist_ok=True)
            (root / path).write_text("[y](no)\n")
        self.assertEqual(
            self.run_script(str(root))[1],
            ["a.md:1: link `b.md`: `b.md` is not a tracked file or directory"],
        )
        self.assertEqual(self.unread, ["b.md", "new/c.md"])

    def test_a_tracked_file_that_is_missing_is_no_target(self):
        root = self.repository(
            "r",
            {
                "a.md": "[x](t.yml) [y](d) [z](docs/b.md#gone) [w](nope) [v][none]\n",
                "t.yml": "",
                "d/e": "",
                "docs/b.md": "[not read](no)\n",
            },
        )
        (root / "t.yml").rename(root / "u.yml")
        (root / "d" / "e").unlink()
        (root / "d").rmdir()
        (root / "docs" / "b.md").unlink()
        missing = "is tracked but missing from the working tree"
        self.assertEqual(
            self.run_script(str(root)),
            (
                1,
                [
                    f"a.md:1: link `d`: `d` {missing}",
                    f"a.md:1: link `docs/b.md#gone`: `docs/b.md` {missing}",
                    "a.md:1: link `nope`: `nope` is not a tracked file or directory",
                    f"a.md:1: link `t.yml`: `t.yml` {missing}",
                    "a.md:1: reference `[none]` is not defined",
                ],
                5,
                0,
            ),
        )

    def test_a_file_that_cannot_be_read_does_not_end_the_check(self):
        root = self.repository("r", {"a.md": "[x](b.md#gone) [y](nope) [z][none]\n"})
        (root / "b.md").symlink_to("nowhere")
        self.git(root, "add", "--all")
        self.assertEqual(
            self.run_script(str(root))[:3],
            (
                1,
                [
                    "a.md:1: link `b.md#gone`: `b.md` cannot be read: No such file or directory",
                    "a.md:1: link `nope`: `nope` is not a tracked file or directory",
                    "a.md:1: reference `[none]` is not defined",
                    "b.md:0: cannot be read: No such file or directory",
                ],
                3,
            ),
        )

    def test_nothing_is_checked_without_the_top_of_a_working_tree(self):
        root = self.repository("r", {"docs/a.md": "[x](../b.md)\n", "b.md": ""})
        plain = self.work / "plain"
        plain.mkdir()
        cases = [
            ("a directory below the top", [str(root / "docs")], {}, "is not the top of"),
            ("no repository", [str(plain)], {}, "not a git repository"),
            ("no such directory", [str(self.work / "none")], {}, "git cannot read"),
            ("no git", [str(root)], {"PATH": str(plain)}, "git is not installed"),
            ("an unknown option", ["--all"], {}, "usage:"),
            ("two directories", [str(root), str(root)], {}, "usage:"),
        ]
        for name, arguments, env, message in cases:
            with self.subTest(name):
                # Without the ceiling, a repository around the temporary
                # directory would be found.
                result = self.python(
                    str(SCRIPT), *arguments, GIT_CEILING_DIRECTORIES=str(self.work), **env
                )
                self.assertEqual((result.returncode, result.stdout), (2, ""), result.stderr)
                self.assertEqual(len(result.stderr.splitlines()), 1, result.stderr)
                self.assertIn(message, result.stderr)

    def test_help(self):
        for option in ["-h", "--help"]:
            with self.subTest(option):
                result = self.python(str(SCRIPT), option)
                self.assertEqual((result.returncode, result.stderr), (0, ""))
                self.assertIn("check-links.py [directory]", result.stdout)

    def test_finding_no_link_is_a_failure(self):
        root = self.repository("r", {"a.md": "`[x](no)`\n"})
        self.assertEqual(
            self.run_script(str(root)),
            (1, ["no link found: the documents or this script are broken"], 0, 0),
        )

    def assert_no_broken_link(self, *arguments):
        status, problems, checked, _ = self.run_script(*arguments)
        # A comparison of the lists would shorten them in the message.
        self.assertEqual(status, 0, "\n".join(problems))
        self.assertGreater(checked, 0)

    @unittest.skipUnless((ROOT / ".git").exists(), "this copy of the repository has no git data")
    def test_the_repository_has_no_broken_link(self):
        self.assert_no_broken_link()

    def test_a_failure_names_every_problem(self):
        root = self.repository("r", {"a.md": "".join(f"[x](no-{n})\n" for n in range(40))})
        with self.assertRaises(AssertionError) as failure:
            self.assert_no_broken_link(str(root))
        for n in range(40):
            self.assertIn(f"a.md:{n + 1}: link `no-{n}`", str(failure.exception))

    def test_a_copy_without_git_data_skips_the_check_of_the_repository(self):
        tests = self.work / "copy" / "scripts" / "tests"
        tests.mkdir(parents=True)
        shutil.copy(SCRIPT, tests.parent)
        shutil.copy(__file__, tests)
        result = self.python(
            "-m",
            "unittest",
            "discover",
            "--start-directory",
            str(tests),
            "-k",
            "test_the_repository_has_no_broken_link",
            PYTHONDONTWRITEBYTECODE="1",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("OK (skipped=1)", result.stderr)

    def test_ci_lists_the_problems_also_after_a_failed_test(self):
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        [step] = [
            step
            for step in workflow.split("\n      - ")
            if "run: python3 scripts/check-links.py" in step
        ]
        self.assertIn("\n        if: ${{ !cancelled() }}\n", step)


if __name__ == "__main__":
    unittest.main()
