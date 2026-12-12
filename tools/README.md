# PE Inspector

A dependency-free, read-only PE32+ metadata inspector for the project's compatibility research.

## Usage

```bash
python tools/inspect_pe.py /path/to/authorized-input.exe
python tools/inspect_pe.py /path/to/authorized-input.exe --json
```

The tool reports PE architecture, sections, data directories, imported module names, file size, and SHA-256. It does not execute, modify, decrypt, unpack, or patch the input binary.

## Tests

```bash
python -m unittest discover -s tests -v
```
