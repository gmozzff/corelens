# Contributing

Thanks for helping improve `corelens`. Contributions should keep the tool
read-only, dependency-free at runtime, and focused on parsing core dump
metadata safely.

## Development setup

Python 3.10 or newer is required. From the repository root:

```bash
python -m venv .venv
# Linux/macOS
. .venv/bin/activate
# Windows PowerShell
# .venv\Scripts\Activate.ps1
python -m pip install -e .
```

## Checks

Run the test suite and byte-compile the package before opening a pull request:

```bash
python -m unittest discover -s tests -v
python -m compileall -q src tests
```

Tests use synthetic ELF fixtures and do not require real or sensitive core
dumps. New parsing behavior should include valid, malformed, and truncated
input cases.

## Pull requests

- Keep changes focused and describe the input format or behavior affected.
- Include tests for bug fixes and new note or ELF parsing support.
- Update the README and changelog when CLI behavior changes.
- Do not include real core dumps; they can contain secrets and personal data.
