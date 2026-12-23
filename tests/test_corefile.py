from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from corelens.corefile import CoreLensError, analyze_core
from helpers import make_elf32_be_core, make_elf64_core, make_note, make_nt_file_descriptor


class AnalyzeCoreTests(unittest.TestCase):
    def analyze_bytes(self, content: bytes):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.core"
            path.write_bytes(content)
            return analyze_core(path)

    def test_reads_elf64_load_segments_and_nt_file_mappings(self):
        report = self.analyze_bytes(make_elf64_core())

        self.assertEqual(report.elf_class, "ELF64")
        self.assertEqual(report.endianness, "little-endian")
        self.assertEqual(report.machine, "x86-64")
        self.assertEqual(report.entry_point, 0x401000)
        self.assertEqual(len(report.load_segments), 1)
        self.assertEqual(report.load_segments[0].virtual_address, 0x400000)
        self.assertEqual(report.load_segments[0].flags, "RX")
        self.assertEqual(len(report.file_mappings), 1)
        self.assertEqual(report.file_mappings[0].path, "/tmp/demo")
        self.assertEqual(report.file_mappings[0].file_offset, 2 * 4096)
        self.assertEqual(report.warnings, ())

    def test_reads_big_endian_elf32_core(self):
        report = self.analyze_bytes(make_elf32_be_core())

        self.assertEqual(report.elf_class, "ELF32")
        self.assertEqual(report.endianness, "big-endian")
        self.assertEqual(report.machine, "ARM")
        self.assertIn("no PT_LOAD", report.warnings[0])

    def test_rejects_non_elf_and_truncated_headers(self):
        with self.assertRaisesRegex(CoreLensError, "not an ELF"):
            self.analyze_bytes(b"not an ELF file!!")
        with self.assertRaisesRegex(CoreLensError, "extends past end"):
            self.analyze_bytes(b"\x7fELF")

    def test_rejects_non_core_elf(self):
        content = bytearray(make_elf64_core())
        content[16:18] = (2).to_bytes(2, "little")
        with self.assertRaisesRegex(CoreLensError, "expected ET_CORE"):
            self.analyze_bytes(bytes(content))

    def test_rejects_truncated_note_record(self):
        malformed_note = (100).to_bytes(4, "little") + (0).to_bytes(4, "little") + (5).to_bytes(4, "little")
        with self.assertRaisesRegex(CoreLensError, "ELF note extends"):
            self.analyze_bytes(make_elf64_core(note_data=malformed_note, include_load=False))

    def test_rejects_truncated_nt_file_mapping_table(self):
        short_descriptor = make_nt_file_descriptor()[:20]
        note = make_note(b"CORE", 0x46494C45, short_descriptor)
        with self.assertRaisesRegex(CoreLensError, "NT_FILE mapping table is truncated"):
            self.analyze_bytes(make_elf64_core(note_data=note, include_load=False))

    def test_rejects_pt_load_outside_file(self):
        content = bytearray(make_elf64_core())
        # Second program header file size is the sixth 64-bit value after type/flags.
        second_header = 64 + 56
        content[second_header + 32:second_header + 40] = (1000).to_bytes(8, "little")
        with self.assertRaisesRegex(CoreLensError, "PT_LOAD segment 1 extends"):
            self.analyze_bytes(bytes(content))

    def test_decodes_prpsinfo_prstatus_and_auxv_notes(self):
        from helpers import make_auxv_descriptor, make_prpsinfo_descriptor, make_x86_64_prstatus_descriptor

        notes = (
            make_note(b"CORE", 3, make_prpsinfo_descriptor("vuln", "./vuln input.bin"))
            + make_note(b"CORE", 1, make_x86_64_prstatus_descriptor(pid=1337, sig=11, rip=0x401234, rsp=0x7FFFFFFFE100))
            + make_note(b"CORE", 6, make_auxv_descriptor(((6, 4096), (9, 0x401000), (7, 0x7F0000000000), (0, 0))))
            + make_note(b"CORE", 0x46494C45, make_nt_file_descriptor())
        )
        report = self.analyze_bytes(make_elf64_core(note_data=notes))

        self.assertIsNotNone(report.process_info)
        assert report.process_info is not None
        self.assertEqual(report.process_info.fname, "vuln")
        self.assertEqual(report.process_info.psargs, "./vuln input.bin")
        self.assertEqual(len(report.threads), 1)
        self.assertEqual(report.threads[0].pid, 1337)
        self.assertEqual(report.threads[0].signal_name, "SIGSEGV")
        self.assertEqual(report.threads[0].registers["rip"], 0x401234)
        self.assertEqual(report.threads[0].registers["rsp"], 0x7FFFFFFFE100)
        self.assertEqual(report.threads[0].registers["rax"], 0xDEADBEEF)
        auxv_map = {entry.name: entry.value for entry in report.auxv}
        self.assertEqual(auxv_map["AT_PAGESZ"], 4096)
        self.assertEqual(auxv_map["AT_ENTRY"], 0x401000)
        self.assertEqual(auxv_map["AT_BASE"], 0x7F0000000000)

    def test_stack_preview_and_core_diff(self):
        import struct
        from corelens.corefile import compare_cores
        from helpers import make_x86_64_prstatus_descriptor

        sp = 0x400000
        notes_a = (
            make_note(b"CORE", 1, make_x86_64_prstatus_descriptor(pid=100, sig=11, rip=0x401111, rsp=sp))
            + make_note(b"CORE", 0x46494C45, make_nt_file_descriptor())
        )
        notes_b = make_note(b"CORE", 1, make_x86_64_prstatus_descriptor(pid=101, sig=6, rip=0x402222, rsp=sp))
        core_a = bytearray(make_elf64_core(note_data=notes_a))
        stack_bytes = struct.pack("<QQ", 0x400123, 0x1122334455667788)
        core_a[-3:] = stack_bytes
        struct.pack_into("<Q", core_a, 64 + 56 + 32, len(stack_bytes))

        with tempfile.TemporaryDirectory() as directory:
            pa = Path(directory) / "a.core"
            pb = Path(directory) / "b.core"
            pa.write_bytes(bytes(core_a))
            pb.write_bytes(make_elf64_core(note_data=notes_b))
            rep_a = analyze_core(pa, stack_words=2)
            rep_b = analyze_core(pb)

        self.assertEqual(len(rep_a.stack_preview), 2)
        self.assertEqual(rep_a.stack_preview[0].value, 0x400123)
        self.assertEqual(rep_a.stack_preview[0].mapping, "/tmp/demo+0x123")
        self.assertEqual(rep_a.stack_preview[1].value, 0x1122334455667788)

        diff = compare_cores(rep_a, rep_b)
        self.assertEqual(diff.left_signal, "SIGSEGV")
        self.assertEqual(diff.right_signal, "SIGABRT")
        self.assertEqual(diff.removed_mappings, ("/tmp/demo",))
        self.assertEqual(diff.register_deltas["rip"], (0x401111, 0x402222))


if __name__ == "__main__":
    unittest.main()
