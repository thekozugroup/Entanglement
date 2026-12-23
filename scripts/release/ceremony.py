#!/usr/bin/env python3
"""Read the release public key from the record of the production key ceremony.

docs/governance/key-ceremony.md holds the records. The release key is the one
of the newest record with `Kind: production`, and only a completed record
counts: every field filled in, every check passed, custodians and witness
distinct. Prints the public key in hex.
"""

import argparse
import datetime
from pathlib import Path
import re

from layout import ReleaseError, main

RECORDS = Path(__file__).resolve().parents[2] / "docs/governance/key-ceremony.md"
FIELDS = (
    "Date (UTC)", "Kind", "entangle version", "Machine / medium", "Ceremony lead", "Witness",
    "Custodians (A / B / C)", "Key fingerprint", "Public key (hex)", "Set id (printed by split)",
    "Reconstruction checks", "Single share rejected",
    "Original and temporary key files destroyed (method)",
    "Shares delivered (custodian -> medium, initials)", "Signatures",
)


def records(text):
    for block in re.findall(r"^```text\nCeremony record\n(.*?)^```$", text, re.M | re.S):
        fields = {}
        for line in block.splitlines():
            name, colon, value = line.partition(":")
            if colon and not line[0].isspace():
                fields[name] = value.strip()
        yield fields


def check(record):
    empty = [name for name in FIELDS if not record.get(name) or "__" in record[name]]
    if empty:
        raise ReleaseError(f"the production ceremony record does not fill in: {', '.join(empty)}")
    for name, pattern in (
        ("Key fingerprint", r"[0-9a-f]{32}"),
        ("Public key (hex)", r"[0-9a-f]{64}"),
        ("Reconstruction checks", r"\(1,2\) pass\s+\(1,3\) pass\s+\(2,3\) pass"),
        ("Single share rejected", r"pass"),
    ):
        if not re.fullmatch(pattern, record[name]):
            raise ReleaseError(f"the production ceremony record has {name}: {record[name]!r}")
    custodians = [person.strip() for person in record["Custodians (A / B / C)"].split("/")]
    if len(custodians) != 3 or not all(custodians) or len(set(custodians)) != 3:
        raise ReleaseError("the production ceremony record needs three different custodians")
    if record["Witness"] in custodians:
        raise ReleaseError("the witness of the ceremony may not be a custodian")


def release_key(text):
    production = []
    for record in records(text):
        if record.get("Kind") == "production":
            try:
                date = datetime.date.fromisoformat(record.get("Date (UTC)", ""))
            except ValueError:
                raise ReleaseError("a production ceremony record has no valid date") from None
            production.append((date, record))
    if not production:
        raise ReleaseError(
            "docs/governance/key-ceremony.md has no record of a production ceremony, "
            "so there is no release key to verify with"
        )
    newest = max(date for date, _ in production)
    latest = [record for date, record in production if date == newest]
    if len(latest) != 1:
        raise ReleaseError(f"two production ceremony records have the date {newest}")
    check(latest[0])
    return latest[0]["Public key (hex)"], latest[0]["Key fingerprint"]


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("records", nargs="?", type=Path, default=RECORDS)
    options = parser.parse_args()
    print(release_key(options.records.read_text(encoding="utf-8"))[0])


if __name__ == "__main__":
    main(run)
