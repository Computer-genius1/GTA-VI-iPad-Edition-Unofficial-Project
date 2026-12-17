#!/usr/bin/env python3
"""Independently assemble and disassemble a translated AArch64 fixture with LLVM."""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from x64_to_arm64_aot import translate


def validate(clang: str, objdump: str) -> str:
    # Include every currently supported emitted AArch64 instruction family.
    source = bytes.fromhex(
        "B8 78 56 34 12 "
        "05 02 00 00 00 2D 01 00 00 00 "
        "25 FF 00 00 00 0D 10 00 00 00 "
        "35 01 00 00 00 90 C3"
    )
    result = translate(source)
    assembly = ".text\n.globl _aot_validation_fixture\n_aot_validation_fixture:\n"
    assembly += "".join(f"  .inst 0x{word:08X}\n" for word in result.words)

    with tempfile.TemporaryDirectory(prefix="aot-arm64-") as temp:
        object_path = Path(temp) / "fixture.o"
        assembled = subprocess.run(
            [clang, "-target", "arm64-apple-ios15.0", "-c", "-x", "assembler",
             "-o", str(object_path), "-"],
            input=assembly, text=True, capture_output=True, check=False,
        )
        if assembled.returncode:
            raise RuntimeError(f"clang rejected emitted words:\n{assembled.stderr}")

        disassembled = subprocess.run(
            [objdump, "--macho", "--disassemble", str(object_path)],
            text=True, capture_output=True, check=False,
        )
        if disassembled.returncode:
            raise RuntimeError(f"llvm-objdump failed:\n{disassembled.stderr}")

    output = disassembled.stdout.lower()
    if "<unknown>" in output or "unknown instruction" in output:
        raise RuntimeError(f"LLVM could not decode one or more emitted words:\n{output}")

    # llvm-objdump may print MOVZ as its preferred 'mov' alias.
    for mnemonic in (r"\bmov\b", r"\bmovk\b", r"\badd\b", r"\bsub\b", r"\band\b", r"\borr\b", r"\beor\b", r"\bnop\b", r"\bret\b"):
        if not re.search(mnemonic, output):
            raise RuntimeError(f"expected AArch64 mnemonic {mnemonic!r} missing:\n{output}")
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clang", default=shutil.which("clang"), required=False)
    parser.add_argument("--objdump", default=shutil.which("llvm-objdump"), required=False)
    args = parser.parse_args()
    if not args.clang or not args.objdump:
        parser.error("clang and llvm-objdump are required (use xcrun --find on macOS)")
    try:
        output = validate(args.clang, args.objdump)
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"AArch64 validation failed: {error}\n")
    print("LLVM independently assembled and decoded the emitted AArch64 fixture.")
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
