from support import SCRIPTS, ReleaseTest

from ceremony import FIELDS, RECORDS, records, release_key
from layout import ReleaseError

KEY = "ab" * 32
RECORD = f"""```text
Ceremony record
Date (UTC):                  2026-12-01
Kind:                        production
entangle version:            entangle 0.1.0
Machine / medium:            laptop 7, tmpfs yes
Ceremony lead:               ada
Witness:                     bob
Custodians (A / B / C):      cem / dana / eve
Key fingerprint:             {"cd" * 16}
Public key (hex):            {KEY}
Set id (printed by split):   0011
Reconstruction checks:       (1,2) pass   (1,3) pass   (2,3) pass
Single share rejected:       pass
Original and temporary key files destroyed (method): shred, power cycle
Shares delivered (custodian -> medium, initials): cem usb, dana usb, eve paper
Deviations / notes:
Signatures: lead ada  witness bob  custodians cem dana eve
```
"""


class Ceremony(ReleaseTest):
    def test_a_completed_record_gives_the_key(self):
        self.assertEqual(release_key(f"# Records\n\n{RECORD}"), (KEY, "cd" * 16))

    def test_the_newest_production_record_counts(self):
        later = RECORD.replace("2026-12-01", "2027-01-05").replace(KEY, "12" * 32)
        rehearsal = RECORD.replace("2026-12-01", "2028-01-05").replace("production", "rehearsal")
        self.assertEqual(release_key(later + RECORD + rehearsal)[0], "12" * 32)
        with self.assertRaisesRegex(ReleaseError, "two production"):
            release_key(RECORD + RECORD)

    def test_the_template_and_a_rehearsal_are_no_record(self):
        template = RECORDS.read_text(encoding="utf-8")
        (blank,) = [r for r in records(template) if r["Kind"] == "rehearsal | production"]
        self.assertEqual(set(FIELDS) - set(blank), set(), "the template lacks a required field")
        for text in ("", template, RECORD.replace("production", "rehearsal")):
            if "\nKind:                        production\n" not in text:
                with self.assertRaisesRegex(ReleaseError, "no record of a production ceremony"):
                    release_key(text)

    def test_incomplete_records_are_refused(self):
        for old, new, reason in (
            ("ada\nWitness", "\nWitness", "does not fill in: Ceremony lead"),
            ("Signatures: lead ada", "Signatures: lead ______", "does not fill in: Signatures"),
            ("(1,3) pass", "(1,3) fail", "Reconstruction checks"),
            ("(1,3) pass", "(1,3) pass/fail", "Reconstruction checks"),
            ("rejected:       pass", "rejected:       fail", "Single share rejected"),
            (KEY, KEY[:-2], "Public key"),
            ("cem / dana / eve", "cem / dana / cem", "three different custodians"),
            ("cem / dana / eve", "cem / dana", "three different custodians"),
            ("Witness:                     bob", "Witness:   eve", "may not be a custodian"),
            ("2026-12-01", "YYYY-MM-DD", "no valid date"),
        ):
            self.assertIn(old, RECORD)
            with self.assertRaisesRegex(ReleaseError, reason, msg=new):
                release_key(RECORD.replace(old, new))
