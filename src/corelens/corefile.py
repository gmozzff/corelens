"""Bounds-checked parser for ELF core dump metadata."""

from __future__ import annotations

import os
import struct
from pathlib import Path
from typing import BinaryIO, Iterator

from .models import CoreReport, FileMapping, LoadSegment, NoteSummary

ELF_MAGIC = b"\x7fELF"
ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1
ELFDATA2MSB = 2
ET_CORE = 4
PT_LOAD = 1
PT_NOTE = 4
NT_FILE = 0x46494C45
PN_XNUM = 0xFFFF
MAX_PROGRAM_HEADERS = 8192
MAX_NOTE_SEGMENT_SIZE = 64 * 1024 * 1024
MAX_TOTAL_NOTE_SIZE = 256 * 1024 * 1024
MAX_NOTE_COUNT = 100_000
MAX_FILE_MAPPINGS = 100_000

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


def analyze_core(path: str | os.PathLike[str]) -> CoreReport:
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

        if elf_class == ELFCLASS32:
            entry_point, program_offset = fields[3], fields[4]
            header_size, program_entry_size, program_count = fields[7], fields[8], fields[9]
        else:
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
                    notes.append(NoteSummary(owner, note_type, len(descriptor)))
                    if len(notes) > MAX_NOTE_COUNT:
                        raise CoreLensError(f"core file contains more than {MAX_NOTE_COUNT} notes")
                    if note_type == NT_FILE:
                        file_mappings.extend(_parse_file_mappings(descriptor, word_size, endian))
                        if len(file_mappings) > MAX_FILE_MAPPINGS:
                            raise CoreLensError(
                                f"core file contains more than {MAX_FILE_MAPPINGS} NT_FILE mappings"
                            )

        if not load_segments:
            warnings.append("no PT_LOAD segments were found")
        if not notes:
            warnings.append("no ELF notes were found")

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
        )
