"""Bounds-checked parser for ELF core dump metadata."""

from __future__ import annotations

import os
import struct
from pathlib import Path
from typing import BinaryIO, Iterator

from .models import (
    AuxvEntry,
    CoreReport,
    FileMapping,
    LoadSegment,
    NoteSummary,
    CoreDiff,
    ProcessInfo,
    StackWord,
    ThreadContext,
)

ELF_MAGIC = b"\x7fELF"
ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1
ELFDATA2MSB = 2
ET_CORE = 4
PT_LOAD = 1
PT_NOTE = 4
NT_PRSTATUS = 1
NT_FPREGSET = 2
NT_PRPSINFO = 3
NT_AUXV = 6
NT_SIGINFO = 0x53494749
NT_FILE = 0x46494C45
PN_XNUM = 0xFFFF
MAX_PROGRAM_HEADERS = 8192
MAX_NOTE_SEGMENT_SIZE = 64 * 1024 * 1024
MAX_TOTAL_NOTE_SIZE = 256 * 1024 * 1024
MAX_NOTE_COUNT = 100_000
MAX_FILE_MAPPINGS = 100_000
MAX_AUXV_ENTRIES = 1024
MAX_STACK_WORDS = 64

MACHINE_NAMES = {
    3: "x86",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    40: "ARM",
    62: "x86-64",
    183: "AArch64",
    243: "RISC-V",
}

NOTE_TYPE_NAMES = {
    NT_PRSTATUS: "NT_PRSTATUS",
    NT_FPREGSET: "NT_FPREGSET",
    NT_PRPSINFO: "NT_PRPSINFO",
    NT_AUXV: "NT_AUXV",
    NT_SIGINFO: "NT_SIGINFO",
    NT_FILE: "NT_FILE",
}

SIGNAL_NAMES = {
    1: "SIGHUP",
    2: "SIGINT",
    3: "SIGQUIT",
    4: "SIGILL",
    5: "SIGTRAP",
    6: "SIGABRT",
    7: "SIGBUS",
    8: "SIGFPE",
    9: "SIGKILL",
    11: "SIGSEGV",
    13: "SIGPIPE",
    14: "SIGALRM",
    15: "SIGTERM",
    31: "SIGSYS",
}

AUXV_NAMES = {
    0: "AT_NULL",
    3: "AT_PHDR",
    4: "AT_PHENT",
    5: "AT_PHNUM",
    6: "AT_PAGESZ",
    7: "AT_BASE",
    8: "AT_FLAGS",
    9: "AT_ENTRY",
    11: "AT_UID",
    12: "AT_EUID",
    13: "AT_GID",
    14: "AT_EGID",
    15: "AT_PLATFORM",
    16: "AT_HWCAP",
    23: "AT_SECURE",
    25: "AT_RANDOM",
    31: "AT_EXECFN",
    33: "AT_SYSINFO_EHDR",
}

X86_64_REG_OFFSETS = (
    ("rip", 16 * 8),
    ("rsp", 19 * 8),
    ("rbp", 4 * 8),
    ("rax", 10 * 8),
    ("rdi", 14 * 8),
    ("rsi", 13 * 8),
    ("rdx", 12 * 8),
    ("rcx", 11 * 8),
    ("r8", 9 * 8),
    ("r9", 8 * 8),
)

AARCH64_REG_OFFSETS = (
    ("pc", 32 * 8),
    ("sp", 31 * 8),
    ("x30", 30 * 8),
    ("x29", 29 * 8),
    ("x0", 0 * 8),
    ("x1", 1 * 8),
    ("x2", 2 * 8),
    ("x3", 3 * 8),
)


class CoreLensError(ValueError):
    """Raised when an input is not a supported, well-formed ELF core file."""


def _checked_read(stream: BinaryIO, offset: int, size: int, file_size: int, what: str) -> bytes:
    if offset < 0 or size < 0 or offset > file_size or size > file_size - offset:
        raise CoreLensError(f"{what} extends past end of file")
    stream.seek(offset)
    data = stream.read(size)
    if len(data) != size:
        raise CoreLensError(f"could not read complete {what}")
    return data


def _align4(value: int) -> int:
    return (value + 3) & ~3


def _read_notes(data: bytes, endian: str) -> Iterator[tuple[str, int, bytes]]:
    """Yield owner, type, and descriptor for each 4-byte-aligned ELF note."""

    offset = 0
    note_header = struct.Struct(endian + "III")
    count = 0
    while offset < len(data):
        remaining_size = len(data) - offset
        if not any(memoryview(data)[offset:]):
            return
        if remaining_size < note_header.size:
            raise CoreLensError("truncated ELF note header")
        name_size, descriptor_size, note_type = note_header.unpack_from(data, offset)
        name_start = offset + note_header.size
        name_end = name_start + name_size
        descriptor_start = _align4(name_end)
        descriptor_end = descriptor_start + descriptor_size
        record_end = _align4(descriptor_end)
        if name_end > len(data) or descriptor_start > len(data) or descriptor_end > len(data) or record_end > len(data):
            raise CoreLensError("ELF note extends past its PT_NOTE segment")

        owner_bytes = data[name_start:name_end].split(b"\0", 1)[0]
        owner = owner_bytes.decode("utf-8", errors="replace")
        descriptor = data[descriptor_start:descriptor_end]
        count += 1
        if count > MAX_NOTE_COUNT:
            raise CoreLensError(f"PT_NOTE contains more than {MAX_NOTE_COUNT} notes")
        yield owner, note_type, descriptor
        offset = record_end


def _parse_file_mappings(descriptor: bytes, word_size: int, endian: str) -> tuple[FileMapping, ...]:
    word_code = "I" if word_size == 4 else "Q"
    word = struct.Struct(endian + word_code)
    if len(descriptor) < word.size * 2:
        raise CoreLensError("NT_FILE descriptor is shorter than its header")
    count, page_size = struct.unpack_from(endian + word_code * 2, descriptor, 0)
    if count > MAX_FILE_MAPPINGS:
        raise CoreLensError(f"NT_FILE mapping count exceeds the limit of {MAX_FILE_MAPPINGS}")
    if page_size == 0:
        raise CoreLensError("NT_FILE page size is zero")
    triples_offset = word.size * 2
    names_offset = triples_offset + count * word.size * 3
    if names_offset > len(descriptor):
        raise CoreLensError("NT_FILE mapping table is truncated")

    names_data = descriptor[names_offset:]
    names = names_data.split(b"\0")
    if names and names[-1] == b"":
        names.pop()
    if len(names) < count:
        raise CoreLensError("NT_FILE does not contain a path for every mapping")

    mappings: list[FileMapping] = []
    triple = struct.Struct(endian + word_code * 3)
    for index in range(count):
        start, end, file_offset_pages = triple.unpack_from(descriptor, triples_offset + index * triple.size)
        if end < start:
            raise CoreLensError("NT_FILE mapping end address is less than its start address")
        mappings.append(
            FileMapping(
                start=start,
                end=end,
                file_offset=file_offset_pages * page_size,
                path=names[index].decode("utf-8", errors="replace"),
            )
        )
    return tuple(mappings)


def _decode_c_string(raw: bytes) -> str:
    return raw.split(b"\0", 1)[0].decode("utf-8", errors="replace").strip()


def _parse_prpsinfo(descriptor: bytes, word_size: int) -> ProcessInfo | None:
    fname_offset = 40 if word_size == 8 else 28
    psargs_offset = fname_offset + 16
    if len(descriptor) < psargs_offset + 80:
        return None
    fname = _decode_c_string(descriptor[fname_offset : fname_offset + 16])
    psargs = _decode_c_string(descriptor[psargs_offset : psargs_offset + 80])
    if not fname and not psargs:
        return None
    return ProcessInfo(fname=fname, psargs=psargs)


def _parse_prstatus(descriptor: bytes, word_size: int, endian: str, machine_id: int) -> ThreadContext | None:
    if word_size == 8:
        if len(descriptor) < 36:
            return None
        si_signo = struct.unpack_from(endian + "i", descriptor, 0)[0]
        cursig = struct.unpack_from(endian + "H", descriptor, 12)[0]
        pid = struct.unpack_from(endian + "i", descriptor, 32)[0]
        reg_base = 112
    else:
        if len(descriptor) < 28:
            return None
        si_signo = struct.unpack_from(endian + "i", descriptor, 0)[0]
        cursig = struct.unpack_from(endian + "H", descriptor, 12)[0]
        pid = struct.unpack_from(endian + "i", descriptor, 24)[0]
        reg_base = 72

    signal_num = cursig if cursig > 0 else max(si_signo, 0)
    signal_name = SIGNAL_NAMES.get(signal_num, f"SIG({signal_num})" if signal_num else "NONE")
    registers: dict[str, int] = {}
    if word_size == 8 and machine_id == 62 and len(descriptor) >= reg_base + 27 * 8:
        for reg_name, reg_offset in X86_64_REG_OFFSETS:
            registers[reg_name] = struct.unpack_from(endian + "Q", descriptor, reg_base + reg_offset)[0]
    elif word_size == 8 and machine_id == 183 and len(descriptor) >= reg_base + 34 * 8:
        for reg_name, reg_offset in AARCH64_REG_OFFSETS:
            registers[reg_name] = struct.unpack_from(endian + "Q", descriptor, reg_base + reg_offset)[0]
    return ThreadContext(pid=pid, signal=signal_num, signal_name=signal_name, registers=registers)


def _parse_auxv(descriptor: bytes, word_size: int, endian: str) -> tuple[AuxvEntry, ...]:
    word_code = "I" if word_size == 4 else "Q"
    pair = struct.Struct(endian + word_code * 2)
    entries: list[AuxvEntry] = []
    for offset in range(0, len(descriptor) - (len(descriptor) % pair.size), pair.size):
        key, value = pair.unpack_from(descriptor, offset)
        if key == 0:
            break
        entries.append(AuxvEntry(key=key, name=AUXV_NAMES.get(key, f"AT_{key}"), value=value))
        if len(entries) >= MAX_AUXV_ENTRIES:
            break
    return tuple(entries)


def _find_mapping_label(address: int, mappings: tuple[FileMapping, ...]) -> str:
    for mapping in mappings:
        if mapping.start <= address < mapping.end:
            return f"{mapping.path}+0x{address - mapping.start:x}"
    return ""


def _read_stack_preview(
    stream: BinaryIO,
    file_size: int,
    sp: int,
    word_size: int,
    endian: str,
    segments: list[LoadSegment],
    mappings: tuple[FileMapping, ...],
    stack_words: int,
) -> tuple[StackWord, ...]:
    if stack_words <= 0:
        return ()
    if stack_words > MAX_STACK_WORDS:
        raise CoreLensError(f"stack_words exceeds the limit of {MAX_STACK_WORDS}")
    word_code = "I" if word_size == 4 else "Q"
    word_struct = struct.Struct(endian + word_code)
    target_seg = None
    for seg in segments:
        if seg.virtual_address <= sp < seg.virtual_address + seg.file_size:
            target_seg = seg
            break
    if target_seg is None:
        return ()
    rel_offset = sp - target_seg.virtual_address
    available = target_seg.file_size - rel_offset
    count = min(stack_words, available // word_size)
    if count <= 0:
        return ()
    raw = _checked_read(stream, target_seg.file_offset + rel_offset, count * word_size, file_size, "stack preview")
    words: list[StackWord] = []
    for index in range(count):
        addr = sp + index * word_size
        val = word_struct.unpack_from(raw, index * word_size)[0]
        words.append(StackWord(address=addr, value=val, mapping=_find_mapping_label(val, mappings)))
    return tuple(words)


def compare_cores(left: CoreReport, right: CoreReport) -> CoreDiff:
    """Compare two analyzed core dumps for mapping and crash context changes."""

    left_paths = {m.path for m in left.file_mappings}
    right_paths = {m.path for m in right.file_mappings}
    left_thread = left.threads[0] if left.threads else None
    right_thread = right.threads[0] if right.threads else None
    left_sig = left_thread.signal_name if left_thread else "NONE"
    right_sig = right_thread.signal_name if right_thread else "NONE"
    left_regs = left_thread.registers if left_thread else {}
    right_regs = right_thread.registers if right_thread else {}
    deltas: dict[str, tuple[int | None, int | None]] = {}
    for reg in sorted(set(left_regs) | set(right_regs)):
        lv = left_regs.get(reg)
        rv = right_regs.get(reg)
        if lv != rv:
            deltas[reg] = (lv, rv)
    return CoreDiff(
        left_path=left.path,
        right_path=right.path,
        added_mappings=tuple(sorted(right_paths - left_paths)),
        removed_mappings=tuple(sorted(left_paths - right_paths)),
        left_signal=left_sig,
        right_signal=right_sig,
        register_deltas=deltas,
    )


def analyze_core(path: str | os.PathLike[str], stack_words: int = 0) -> CoreReport:
    """Read ELF metadata and Linux file mappings without loading core memory."""

    source = Path(path)
    with source.open("rb") as stream:
        file_size = os.fstat(stream.fileno()).st_size
        ident = _checked_read(stream, 0, 16, file_size, "ELF identification")
        if ident[:4] != ELF_MAGIC:
            raise CoreLensError("input is not an ELF file")

        elf_class = ident[4]
        if elf_class not in (ELFCLASS32, ELFCLASS64):
            raise CoreLensError(f"unsupported ELF class value {elf_class}")
        data_encoding = ident[5]
        if data_encoding not in (ELFDATA2LSB, ELFDATA2MSB):
            raise CoreLensError(f"unsupported ELF data encoding value {data_encoding}")
        if ident[6] != 1:
            raise CoreLensError(f"unsupported ELF identification version {ident[6]}")
        endian = "<" if data_encoding == ELFDATA2LSB else ">"
        endian_name = "little-endian" if endian == "<" else "big-endian"

        if elf_class == ELFCLASS32:
            header_format = endian + "HHIIIIIHHHHHH"
            program_format = endian + "IIIIIIII"
            word_size = 4
            elf_name = "ELF32"
        else:
            header_format = endian + "HHIQQQIHHHHHH"
            program_format = endian + "IIQQQQQQ"
            word_size = 8
            elf_name = "ELF64"

        header_struct = struct.Struct(header_format)
        program_struct = struct.Struct(program_format)
        header_data = _checked_read(stream, 16, header_struct.size, file_size, "ELF header")
        fields = header_struct.unpack(header_data)
        file_type, machine_id, elf_version = fields[:3]
        if file_type != ET_CORE:
            raise CoreLensError(f"ELF file type is {file_type}, expected ET_CORE (4)")
        if elf_version != 1:
            raise CoreLensError(f"unsupported ELF header version {elf_version}")

        entry_point, program_offset = fields[3], fields[4]
        header_size, program_entry_size, program_count = fields[7], fields[8], fields[9]
        minimum_header_size = 16 + header_struct.size
        if header_size < minimum_header_size:
            raise CoreLensError("ELF header size is smaller than the required header fields")
        if header_size > file_size:
            raise CoreLensError("ELF header size extends past end of file")
        if program_count == PN_XNUM:
            raise CoreLensError("extended ELF program header counts are not supported")
        if program_count > MAX_PROGRAM_HEADERS:
            raise CoreLensError(f"program header count exceeds the limit of {MAX_PROGRAM_HEADERS}")
        if program_count and program_entry_size < program_struct.size:
            raise CoreLensError("ELF program header entry size is too small")
        table_size = program_count * program_entry_size
        if program_offset > file_size or table_size > file_size - program_offset:
            raise CoreLensError("ELF program header table extends past end of file")

        load_segments: list[LoadSegment] = []
        notes: list[NoteSummary] = []
        file_mappings: list[FileMapping] = []
        warnings: list[str] = []
        threads: list[ThreadContext] = []
        auxv: list[AuxvEntry] = []
        process_info: ProcessInfo | None = None
        total_note_size = 0

        for index in range(program_count):
            entry_offset = program_offset + index * program_entry_size
            entry_data = _checked_read(stream, entry_offset, program_struct.size, file_size, "ELF program header")
            values = program_struct.unpack(entry_data)
            if elf_class == ELFCLASS32:
                segment_type, offset, virtual_address, _physical, file_bytes, memory_bytes, flags, _alignment = values
            else:
                segment_type, flags, offset, virtual_address, _physical, file_bytes, memory_bytes, _alignment = values

            if segment_type == PT_LOAD:
                if file_bytes > memory_bytes:
                    raise CoreLensError(f"PT_LOAD segment {index} has file size larger than memory size")
                if offset > file_size or file_bytes > file_size - offset:
                    raise CoreLensError(f"PT_LOAD segment {index} extends past end of file")
                flag_text = "".join(letter for bit, letter in ((4, "R"), (2, "W"), (1, "X")) if flags & bit) or "-"
                load_segments.append(
                    LoadSegment(
                        index=index,
                        virtual_address=virtual_address,
                        memory_size=memory_bytes,
                        file_offset=offset,
                        file_size=file_bytes,
                        flags=flag_text,
                    )
                )
            elif segment_type == PT_NOTE:
                if offset > file_size or file_bytes > file_size - offset:
                    raise CoreLensError(f"PT_NOTE segment {index} extends past end of file")
                if file_bytes > MAX_NOTE_SEGMENT_SIZE:
                    raise CoreLensError(
                        f"PT_NOTE segment {index} exceeds the {MAX_NOTE_SEGMENT_SIZE}-byte parsing limit"
                    )
                total_note_size += file_bytes
                if total_note_size > MAX_TOTAL_NOTE_SIZE:
                    raise CoreLensError(
                        f"PT_NOTE data exceeds the {MAX_TOTAL_NOTE_SIZE}-byte total parsing limit"
                    )
                note_data = _checked_read(stream, offset, file_bytes, file_size, f"PT_NOTE segment {index}")
                for owner, note_type, descriptor in _read_notes(note_data, endian):
                    type_name = NOTE_TYPE_NAMES.get(note_type, f"0x{note_type:x}")
                    notes.append(NoteSummary(owner, note_type, len(descriptor), type_name))
                    if len(notes) > MAX_NOTE_COUNT:
                        raise CoreLensError(f"core file contains more than {MAX_NOTE_COUNT} notes")
                    if note_type == NT_FILE:
                        file_mappings.extend(_parse_file_mappings(descriptor, word_size, endian))
                        if len(file_mappings) > MAX_FILE_MAPPINGS:
                            raise CoreLensError(
                                f"core file contains more than {MAX_FILE_MAPPINGS} NT_FILE mappings"
                            )
                    elif note_type == NT_PRPSINFO and process_info is None:
                        process_info = _parse_prpsinfo(descriptor, word_size)
                    elif note_type == NT_PRSTATUS:
                        thread = _parse_prstatus(descriptor, word_size, endian, machine_id)
                        if thread is not None:
                            threads.append(thread)
                    elif note_type == NT_AUXV and not auxv:
                        auxv.extend(_parse_auxv(descriptor, word_size, endian))

        if not load_segments:
            warnings.append("no PT_LOAD segments were found")
        if not notes:
            warnings.append("no ELF notes were found")

        stack_preview: tuple[StackWord, ...] = ()
        if stack_words > 0 and threads:
            primary_regs = threads[0].registers
            sp = primary_regs.get("rsp") if "rsp" in primary_regs else primary_regs.get("sp")
            if sp is not None:
                stack_preview = _read_stack_preview(
                    stream, file_size, sp, word_size, endian, load_segments, tuple(file_mappings), stack_words
                )

        machine = MACHINE_NAMES.get(machine_id, f"unknown ({machine_id})")
        return CoreReport(
            path=str(source),
            file_size=file_size,
            elf_class=elf_name,
            endianness=endian_name,
            machine=machine,
            entry_point=entry_point,
            program_header_count=program_count,
            load_segments=tuple(load_segments),
            notes=tuple(notes),
            file_mappings=tuple(file_mappings),
            warnings=tuple(warnings),
            process_info=process_info,
            threads=tuple(threads),
            auxv=tuple(auxv),
            stack_preview=stack_preview,
        )
