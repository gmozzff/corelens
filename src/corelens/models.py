"""Typed report models shared by the parser and formatters."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class LoadSegment:
    """Metadata for one ELF ``PT_LOAD`` program header."""

    index: int
    virtual_address: int
    memory_size: int
    file_offset: int
    file_size: int
    flags: str


@dataclass(frozen=True)
class FileMapping:
    """One mapping described by a Linux ``NT_FILE`` note."""

    start: int
    end: int
    file_offset: int
    path: str


@dataclass(frozen=True)
class NoteSummary:
    """Small note metadata record; note descriptors are not retained."""

    owner: str
    note_type: int
    descriptor_size: int
    type_name: str = ""


@dataclass(frozen=True)
class AuxvEntry:
    """One auxiliary vector entry decoded from ``NT_AUXV``."""

    key: int
    name: str
    value: int


@dataclass(frozen=True)
class ThreadContext:
    """Crash signal and register snapshot decoded from ``NT_PRSTATUS``."""

    pid: int
    signal: int
    signal_name: str
    registers: dict[str, int]


@dataclass(frozen=True)
class ProcessInfo:
    """Process name and command line decoded from ``NT_PRPSINFO``."""

    fname: str
    psargs: str


@dataclass(frozen=True)
class StackWord:
    """One word read from the crashing thread stack pointer."""

    address: int
    value: int
    mapping: str = ""


@dataclass(frozen=True)
class CoreDiff:
    """Comparison summary between two ELF core dumps."""

    left_path: str
    right_path: str
    added_mappings: tuple[str, ...]
    removed_mappings: tuple[str, ...]
    left_signal: str
    right_signal: str
    register_deltas: dict[str, tuple[int | None, int | None]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CoreReport:
    """Static metadata extracted from an ELF core dump."""

    path: str
    file_size: int
    elf_class: str
    endianness: str
    machine: str
    entry_point: int
    program_header_count: int
    load_segments: tuple[LoadSegment, ...]
    notes: tuple[NoteSummary, ...]
    file_mappings: tuple[FileMapping, ...]
    warnings: tuple[str, ...]
    process_info: ProcessInfo | None = None
    threads: tuple[ThreadContext, ...] = ()
    auxv: tuple[AuxvEntry, ...] = ()
    stack_preview: tuple[StackWord, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation of this report."""

        return asdict(self)
