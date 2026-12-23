"""Synthetic ELF core fixtures used by the test suite."""

from __future__ import annotations

import struct

NT_FILE = 0x46494C45


def _pad4(data: bytes) -> bytes:
    return data + b"\0" * ((-len(data)) % 4)


def make_note(owner: bytes, note_type: int, descriptor: bytes, endian: str = "<") -> bytes:
    owner = owner + (b"" if owner.endswith(b"\0") else b"\0")
    return (
        struct.pack(endian + "III", len(owner), len(descriptor), note_type)
        + _pad4(owner)
        + _pad4(descriptor)
    )


def make_nt_file_descriptor(endian: str = "<", word_size: int = 8) -> bytes:
    code = "I" if word_size == 4 else "Q"
    words = [1, 4096, 0x400000, 0x401000, 2]
    return struct.pack(endian + code * len(words), *words) + b"/tmp/demo\0"


def make_elf64_core(note_data: bytes | None = None, include_load: bool = True) -> bytes:
    if note_data is None:
        note_data = make_note(b"CORE", NT_FILE, make_nt_file_descriptor())
    ident = b"\x7fELF" + bytes((2, 1, 1, 0)) + bytes(8)
    header_size = 64
    program_entry_size = 56
    program_count = 2 if include_load else 1
    note_offset = header_size + program_entry_size * program_count
    load_payload = b"abc" if include_load else b""
    load_offset = note_offset + len(note_data)
    header = struct.pack(
        "<HHIQQQIHHHHHH",
        4,
        62,
        1,
        0x401000,
        header_size,
        0,
        0,
        header_size,
        program_entry_size,
        program_count,
        0,
        0,
        0,
    )
    note_header = struct.pack(
        "<IIQQQQQQ", 4, 0, note_offset, 0, 0, len(note_data), len(note_data), 4
    )
    headers = [note_header]
    if include_load:
        headers.append(
            struct.pack("<IIQQQQQQ", 1, 5, load_offset, 0x400000, 0, len(load_payload), 0x1000, 0x1000)
        )
    return ident + header + b"".join(headers) + note_data + load_payload


def make_elf32_be_core() -> bytes:
    ident = b"\x7fELF" + bytes((1, 2, 1, 0)) + bytes(8)
    header = struct.pack(
        ">HHIIIIIHHHHHH",
        4,
        40,
        1,
        0,
        52,
        0,
        0,
        52,
        32,
        0,
        0,
        0,
        0,
    )
    return ident + header


def make_prpsinfo_descriptor(fname: str = "demo", psargs: str = "./demo --flag") -> bytes:
    buf = bytearray(136)
    fbytes = fname.encode("utf-8")[:15]
    pbytes = psargs.encode("utf-8")[:79]
    buf[40 : 40 + len(fbytes)] = fbytes
    buf[56 : 56 + len(pbytes)] = pbytes
    return bytes(buf)


def make_x86_64_prstatus_descriptor(
    pid: int = 4242, sig: int = 11, rip: int = 0x401234, rsp: int = 0x7FFFFFFFE000
) -> bytes:
    buf = bytearray(336)
    struct.pack_into("<i", buf, 0, sig)
    struct.pack_into("<H", buf, 12, sig)
    struct.pack_into("<i", buf, 32, pid)
    reg_base = 112
    struct.pack_into("<Q", buf, reg_base + 16 * 8, rip)
    struct.pack_into("<Q", buf, reg_base + 19 * 8, rsp)
    struct.pack_into("<Q", buf, reg_base + 10 * 8, 0xDEADBEEF)
    return bytes(buf)


def make_auxv_descriptor(entries: tuple[tuple[int, int], ...] = ((6, 4096), (9, 0x401000), (0, 0))) -> bytes:
    return b"".join(struct.pack("<QQ", k, v) for k, v in entries)
