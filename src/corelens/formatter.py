"""Render core dump reports as text, JSON, or Markdown."""

from __future__ import annotations

import json

from .models import CoreReport


def render_text(report: CoreReport) -> str:
    lines = [
        f"corelens :: {report.path}",
        f"  File size          : {report.file_size} bytes",
        f"  Format             : {report.elf_class} {report.endianness}",
        f"  Machine            : {report.machine}",
        f"  Entry point        : 0x{report.entry_point:x}",
        f"  Program headers    : {report.program_header_count}",
        f"  Load segments      : {len(report.load_segments)}",
        f"  ELF notes          : {len(report.notes)}",
        f"  NT_FILE mappings   : {len(report.file_mappings)}",
    ]
    if report.process_info:
        lines.extend(["", "[Process info]"])
        if report.process_info.fname:
            lines.append(f"  Executable         : {report.process_info.fname}")
        if report.process_info.psargs:
            lines.append(f"  Command line       : {report.process_info.psargs}")
    if report.threads:
        lines.extend(["", "[Crash context / threads]"])
        for index, thread in enumerate(report.threads):
            lines.append(f"  Thread #{index}: pid={thread.pid} signal={thread.signal_name} ({thread.signal})")
            if thread.registers:
                reg_pairs = " ".join(f"{name}=0x{value:x}" for name, value in thread.registers.items())
                lines.append(f"    {reg_pairs}")
    if report.auxv:
        lines.extend(["", "[Auxiliary vector]"])
        for entry in report.auxv:
            lines.append(f"  {entry.name:<18} 0x{entry.value:x}")
    if report.load_segments:
        lines.extend(["", "[PT_LOAD segments]"])
        lines.append("  #   Virtual address    Memory size   File size   Perms")
        for segment in report.load_segments:
            lines.append(
                f"  {segment.index:<3} 0x{segment.virtual_address:016x}"
                f"  0x{segment.memory_size:08x}  0x{segment.file_size:08x}  {segment.flags}"
            )
    if report.file_mappings:
        lines.extend(["", "[NT_FILE mappings]"])
        for mapping in report.file_mappings:
            lines.append(
                f"  0x{mapping.start:016x}-0x{mapping.end:016x}"
                f"  file+0x{mapping.file_offset:x}  {mapping.path}"
            )
    if report.notes:
        lines.extend(["", "[ELF notes]"])
        for note in report.notes:
            label = f"{note.type_name} (0x{note.note_type:x})" if note.type_name else f"0x{note.note_type:x}"
            lines.append(
                f"  owner={note.owner or '(empty)'} type={label}"
                f" descriptor={note.descriptor_size} bytes"
            )
    if report.warnings:
        lines.extend(["", "[Warnings]"])
        lines.extend(f"  - {warning}" for warning in report.warnings)
    return "\n".join(lines) + "\n"


def render_json(report: CoreReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=True) + "\n"


def render_markdown(report: CoreReport) -> str:
    escaped_path = report.path.replace("`", "\\`").replace("\n", " ")
    lines = [
        f"# Core dump report: `{escaped_path}`",
        "",
        "| Property | Value |",
        "| --- | --- |",
        f"| File size | {report.file_size} bytes |",
        f"| Format | {report.elf_class} {report.endianness} |",
        f"| Machine | {report.machine} |",
        f"| Entry point | `0x{report.entry_point:x}` |",
        f"| Program headers | {report.program_header_count} |",
        f"| Load segments | {len(report.load_segments)} |",
        f"| ELF notes | {len(report.notes)} |",
        f"| NT_FILE mappings | {len(report.file_mappings)} |",
    ]
    if report.process_info:
        if report.process_info.fname:
            lines.append(f"| Process | `{report.process_info.fname}` |")
        if report.process_info.psargs:
            args_safe = report.process_info.psargs.replace("|", "\\|").replace("`", "\\`")
            lines.append(f"| Command line | `{args_safe}` |")
    if report.threads:
        lines.extend([
            "",
            "## Crash context",
            "",
            "| Thread | PID | Signal | Key registers |",
            "| ---: | ---: | --- | --- |",
        ])
        for index, thread in enumerate(report.threads):
            regs = ", ".join(f"`{k}=0x{v:x}`" for k, v in thread.registers.items()) or "-"
            lines.append(f"| {index} | {thread.pid} | `{thread.signal_name}` ({thread.signal}) | {regs} |")
    if report.auxv:
        lines.extend([
            "",
            "## Auxiliary vector",
            "",
            "| Entry | Value |",
            "| --- | ---: |",
        ])
        for entry in report.auxv:
            lines.append(f"| `{entry.name}` | `0x{entry.value:x}` |")
    if report.load_segments:
        lines.extend([
            "",
            "## PT_LOAD segments",
            "",
            "| Index | Virtual address | Memory size | File size | Permissions |",
            "| ---: | ---: | ---: | ---: | :--- |",
        ])
        for segment in report.load_segments:
            lines.append(
                f"| {segment.index} | `0x{segment.virtual_address:x}` |"
                f" `0x{segment.memory_size:x}` | `0x{segment.file_size:x}` | {segment.flags} |"
            )
    if report.file_mappings:
        lines.extend([
            "",
            "## NT_FILE mappings",
            "",
            "| Address range | File offset | Path |",
            "| --- | ---: | --- |",
        ])
        for mapping in report.file_mappings:
            path = mapping.path.replace("|", "\\|").replace("`", "\\`").replace("\n", " ")
            lines.append(
                f"| `0x{mapping.start:x}-0x{mapping.end:x}` |"
                f" `0x{mapping.file_offset:x}` | `{path}` |"
            )
    if report.notes:
        lines.extend(["", "## ELF notes", ""])
        for note in report.notes:
            label = f"{note.type_name} (`0x{note.note_type:x}`)" if note.type_name else f"`0x{note.note_type:x}`"
            lines.append(
                f"- `{note.owner or '(empty)'}`: type {label}, "
                f"descriptor {note.descriptor_size} bytes"
            )
    if report.warnings:
        lines.extend(["", "## Warnings", ""])
        lines.extend(f"- {warning}" for warning in report.warnings)
    return "\n".join(lines) + "\n"
