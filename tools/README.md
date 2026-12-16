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

## Experimental PE-to-AArch64 AOT path

The experimental pipeline can locate one AMD64 function through the PE
exception directory (`.pdata`), extract its raw file-backed bytes, and pass
them to the intentionally tiny AOT translator:

```bash
python tools/pe_aot_pipeline.py /path/to/authorized-input.exe \
  --function-rva 0x056A1EC8 \
  --output function.arm64.bin
```

This currently supports only straight-line functions using `MOV EAX,imm32`,
`ADD EAX,imm32`, `XOR EAX,EAX`, `NOP`, and terminal `RET`. The translator
has a 4 KiB input cap even though the PE extractor allows up to 1 MiB by
default. Any unsupported instruction, oversized function, invalid function
range, or malformed metadata causes a refusal rather than guessed output.
The generated ARM64 bytes are not executed by this tool. This is a research
prototype, not a game loader or playable runtime.

On macOS, the iPad CI additionally assembles the emitted words with Apple's
Clang and disassembles them with LLVM to independently validate the encodings.
