# Security Policy

## Supported versions

Only the latest release is currently supported with security fixes.

## Reporting a vulnerability

Please do not open a public issue for a vulnerability involving crafted ELF
files or unsafe output handling. Use GitHub's private vulnerability reporting
for this repository when available. Include a minimal synthetic reproducer and
the affected version. Do not attach a real core dump because it may contain
credentials, personal information, or other confidential process memory.

`corelens` parses untrusted files as data and never executes code from them.
The parser applies file bounds checks and limits the size of note segments it
reads. Users should still handle core dumps as sensitive files.
