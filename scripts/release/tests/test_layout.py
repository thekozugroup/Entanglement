from support import ReleaseTest, elf, mach_o, readelf

from layout import ReleaseError, asset_names, check_glibc, check_program, check_tag
from layout import program_version


class Layout(ReleaseTest):
    def test_a_release_has_four_archives_with_four_companions_each(self):
        names = asset_names("v1.2.3-rc.1")
        self.assertEqual(len(names), 20)
        for suffix in ("", ".sha256", ".b3", ".sigstore", ".ed25519"):
            self.assertIn(
                "entanglement-v1.2.3-rc.1-aarch64-unknown-linux-gnu.tar.gz" + suffix, names)

    def test_only_installable_tags_are_accepted(self):
        for tag in ("v0.1.0", "v1.2.3-rc.1", "v1.2.3-rc1"):
            self.assertEqual(check_tag(tag), tag)
        for tag in ("", "1.2.3", "v1.2", "v1.2.3/x", "v0.1.0-3-gabc123-dirty", "v1.2.3\n", "v1.2.3 "):
            with self.assertRaises(ReleaseError, msg=tag):
                check_tag(tag)

    def test_trial_builds_report_the_crate_version(self):
        self.assertEqual(program_version("v0.1.0"), "0.1.0")
        self.assertEqual(program_version("v0.1.0-rc.1"), "0.1.0-rc.1")
        self.assertEqual(program_version("v0.1.0-dev.0123456789ab"), "0.1.0")
        self.assertEqual(program_version("v0.1.0-rc.1.dev.0123456789ab"), "0.1.0-rc.1")

    def test_glibc_ceiling(self):
        # The version symbols section names GLIBC_9.9: only the needs count.
        self.assertEqual(check_glibc(readelf("GLIBC_2.35")), (2, 35))
        # 2.4 is older than 2.35.
        self.assertEqual(check_glibc(readelf("GLIBC_2.3.4")), (2, 4))
        for newest, reason in (
            ("GLIBC_2.36", "needs GLIBC_2.36"),
            ("GLIBC_2.39", "needs GLIBC_2.39"),
            ("GLIBC_3.0", "needs GLIBC_3.0"),
            ("GLIBC_ABI_DT_RELR", "GLIBC_ABI_DT_RELR"),
            ("GLIBC_PRIVATE", "GLIBC_PRIVATE"),
        ):
            with self.assertRaisesRegex(ReleaseError, reason):
                check_glibc(readelf(newest))
        with self.assertRaisesRegex(ReleaseError, "no glibc version"):
            check_glibc("")

    def test_relocations_and_libraries_the_target_system_lacks(self):
        with self.assertRaisesRegex(ReleaseError, "DT_RELR"):
            check_glibc(readelf(dynamic=" 0x0000000000000024 (RELR)               0x2f8"))
        with self.assertRaisesRegex(ReleaseError, "libssl.so.3"):
            check_glibc(readelf(
                dynamic=" 0x0000000000000001 (NEEDED)             Shared library: [libssl.so.3]"))

    def test_program_format_and_cpu(self):
        self.readelf(readelf())
        program = self.root / "entangle"
        for contents, target in (
            (elf(62), "x86_64-unknown-linux-gnu"),
            (elf(183), "aarch64-unknown-linux-gnu"),
            (mach_o(0x0100000C), "aarch64-apple-darwin"),
            (mach_o(0x01000007), "x86_64-apple-darwin"),
        ):
            program.write_bytes(contents)
            check_program(program, target)
        for contents, target in (
            (elf(62), "aarch64-unknown-linux-gnu"),
            (elf(62), "x86_64-apple-darwin"),
            (mach_o(0x01000007), "aarch64-apple-darwin"),
            (b"#!/bin/sh\n", "x86_64-unknown-linux-gnu"),
            (b"", "aarch64-apple-darwin"),
        ):
            program.write_bytes(contents)
            with self.assertRaisesRegex(ReleaseError, "is not a"):
                check_program(program, target)

    def test_a_program_that_needs_a_newer_glibc_is_refused(self):
        program = self.root / "entangled"
        program.write_bytes(elf(62))
        self.readelf(readelf("GLIBC_2.39"))
        with self.assertRaisesRegex(ReleaseError, "entangled needs GLIBC_2.39"):
            check_program(program, "x86_64-unknown-linux-gnu")
        self.program("readelf", "#!/bin/sh\necho 'readelf: Error: damaged' >&2\n")
        with self.assertRaisesRegex(ReleaseError, "damaged"):
            check_program(program, "x86_64-unknown-linux-gnu")
