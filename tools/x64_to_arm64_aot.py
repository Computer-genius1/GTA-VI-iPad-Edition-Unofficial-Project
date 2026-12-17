#!/usr/bin/env python3
"""Tiny, fail-closed x86-64 to AArch64 AOT translation experiment.

This is deliberately NOT a general x86-64 translator. It accepts a single
straight-line function using only MOV EAX,imm32; ADD/SUB/AND/OR/XOR EAX,imm32; XOR EAX,EAX;
NOP; and RET. It emits little-endian AArch64 instruction words for a
scalar-return ABI experiment. It does not parse PE files or execute output.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
import sys


class TranslationError(ValueError):
    """Raised when an instruction is outside the explicitly supported subset."""


@dataclass(frozen=True)
class TranslationResult:
    words: tuple[int, ...]
    source_offsets: tuple[int, ...]

    @property
    def machine_code(self) -> bytes:
        return b"".join(word.to_bytes(4, "little") for word in self.words)


def _mov_w_imm(register: int, value: int) -> tuple[int, int]:
    """Materialize a 32-bit value using MOVZ + MOVK (no literal pool)."""
    low = value & 0xFFFF
    high = (value >> 16) & 0xFFFF
    movz = 0x52800000 | (low << 5) | register
    movk = 0x72A00000 | (high << 5) | register
    return movz, movk


def _binary_w_imm(value: int, operation: str) -> tuple[int, int, int]:
    """Materialize an immediate in W1 and apply it to W0."""
    encodings = {
        "add": 0x0B010000,  # ADD W0,W0,W1
        "sub": 0x4B010000,  # SUB W0,W0,W1
        "and": 0x0A010000,  # AND W0,W0,W1
        "or": 0x2A010000,   # ORR W0,W0,W1
        "xor": 0x4A010000,  # EOR W0,W0,W1
    }
    if operation not in encodings:
        raise TranslationError(f"unsupported scalar operation: {operation}")
    return (*_mov_w_imm(1, value), encodings[operation])

def translate(code: bytes) -> TranslationResult:
    """Translate one tiny x86-64 scalar-return function to AArch64 words."""
    if not code:
        raise TranslationError("empty input")
    if len(code) > 4096:
        raise TranslationError("input exceeds the 4096-byte experiment limit")

    words: list[int] = []
    offsets: list[int] = []
    cursor = 0
    saw_return = False
    eax_initialized = False

    while cursor < len(code):
        start = cursor
        opcode = code[cursor]
        cursor += 1

        if opcode == 0xB8:  # MOV EAX, imm32
            if cursor + 4 > len(code):
                raise TranslationError(f"truncated MOV EAX,imm32 at +0x{start:X}")
            value = int.from_bytes(code[cursor:cursor + 4], "little")
            cursor += 4
            emitted = _mov_w_imm(0, value)
            eax_initialized = True
        elif opcode in (0x05, 0x2D, 0x25, 0x0D, 0x35):
            operation = {
                0x05: "add", 0x2D: "sub", 0x25: "and",
                0x0D: "or", 0x35: "xor",
            }[opcode]
            if cursor + 4 > len(code):
                raise TranslationError(f"truncated {operation.upper()} EAX,imm32 at +0x{start:X}")
            if not eax_initialized:
                raise TranslationError(f"{operation.upper()} before a known EAX definition at +0x{start:X}")
            value = int.from_bytes(code[cursor:cursor + 4], "little")
            cursor += 4
            emitted = _binary_w_imm(value, operation)
        elif opcode == 0x31:
            if cursor >= len(code) or code[cursor] != 0xC0:
                raise TranslationError(f"unsupported XOR form at +0x{start:X}")
            cursor += 1
            emitted = (0x52800000,)  # MOVZ W0,#0
            eax_initialized = True
        elif opcode == 0x90:  # NOP
            emitted = (0xD503201F,)
        elif opcode == 0xC3:  # RET
            if cursor != len(code):
                raise TranslationError(f"bytes after RET at +0x{start:X}")
            if not eax_initialized:
                raise TranslationError("RET reached without a known EAX return value")
            emitted = (0xD65F03C0,)
            saw_return = True
        else:
            raise TranslationError(f"unsupported opcode 0x{opcode:02X} at +0x{start:X}")

        words.extend(emitted)
        offsets.extend([start] * len(emitted))

        if saw_return:
            break

    if not saw_return:
        raise TranslationError("function has no terminal RET")
    return TranslationResult(tuple(words), tuple(offsets))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="raw x86-64 function bytes")
    parser.add_argument("-o", "--output", type=Path, help="write AArch64 machine-code bytes")
    args = parser.parse_args(argv)

    try:
        result = translate(args.input.read_bytes())
    except (OSError, TranslationError) as error:
        print(f"AOT translation refused: {error}", file=sys.stderr)
        return 2

    if args.output:
        args.output.write_bytes(result.machine_code)
        print(f"wrote {len(result.machine_code)} bytes to {args.output}")
    else:
        print(" ".join(f"{word:08X}" for word in result.words))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
