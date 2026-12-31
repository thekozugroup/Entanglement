#!/usr/bin/env python3
"""Tell the maintainers what the daily advisory check found.

Reads the logs of the failed jobs of this workflow run. Opens an issue with the
label `advisory`, or adds a comment to the open one, for every advisory and
every yanked version that the issue does not list yet. An issue can stay open
for weeks, so an open issue must not hide a later advisory.

A failed job whose log names neither is listed as well: something is wrong, and
nobody else looks at a daily run.
"""

import os
import re

from layout import ReleaseError, main
from promote import api, gh, pages

LABEL = "advisory"
TITLE = "Advisory check failed: a dependency needs an update"
# Only what this script wrote counts as listed. Anyone can comment on an issue.
AUTHOR = "github-actions[bot]"
ENTRY = re.compile(r"^- (.+?) \(in .*\)\r?$", re.M)


def findings(log):
    """The advisories and the yanked versions in the output of cargo-deny."""
    log = re.sub(r"\x1b\[[0-9;]*m", "", log)
    yanked = re.findall(r"error\[yanked\].*?([\w-]+) (\d\S*) registry\+", log, re.S)
    return {
        *re.findall(r"\bID: (RUSTSEC-[0-9]{4}-[0-9]{4})\b", log),
        *(f"yanked: {crate} {version}" for crate, version in yanked),
    }


def failed_jobs(repository, run):
    """Finding -> the jobs that report it."""
    found = {}
    for job in pages(f"repos/{repository}/actions/runs/{run}/jobs", "jobs"):
        if job["conclusion"] != "failure":
            continue
        try:
            log = gh(f"repos/{repository}/actions/jobs/{job['id']}/logs").decode(errors="replace")
        except ReleaseError as error:
            print(error)
            log = ""
        for finding in findings(log) or {"failed without naming an advisory"}:
            found.setdefault(finding, set()).add(job["name"])
    return found


def listed(repository, issue):
    texts = [issue, *pages(f"repos/{repository}/issues/{issue['number']}/comments")]
    return {
        entry
        for text in texts
        if text["user"]["login"] == AUTHOR
        for entry in ENTRY.findall(text["body"] or "")
    }


def report(repository, run, server="https://github.com"):
    found = failed_jobs(repository, run)
    issues = [
        issue
        for issue in pages(f"repos/{repository}/issues?state=open&labels={LABEL}")
        if "pull_request" not in issue
    ]
    known = {entry for issue in issues for entry in listed(repository, issue)}
    new = sorted(set(found) - known)
    if not new:
        print("An open issue lists every finding of this run.")
        return
    body = "\n".join([
        "The daily advisory check found:",
        "",
        *(f"- {finding} (in {', '.join(sorted(found[finding]))})" for finding in new),
        "",
        f"Log: {server}/{repository}/actions/runs/{run}",
        "",
        "The steps and the deadlines are in docs/release/advisories.md. "
        "They also say what to do about a yanked version.",
    ])
    if issues:
        path, fields = f"repos/{repository}/issues/{issues[0]['number']}/comments", ()
    else:
        path = f"repos/{repository}/issues"
        fields = ("--raw-field", f"title={TITLE}", "--raw-field", f"labels[]={LABEL}")
    written = api(path, "--method", "POST", *fields, "--raw-field", f"body={body}")
    print(f"{len(new)} new finding(s): {written['html_url']}")


def run():
    report(os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_RUN_ID"],
           os.environ["GITHUB_SERVER_URL"])


if __name__ == "__main__":
    main(run)
