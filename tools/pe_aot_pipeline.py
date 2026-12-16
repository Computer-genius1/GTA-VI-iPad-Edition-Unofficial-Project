#!/usr/bin/env python3
"""Extract one AMD64 PE function from .pdata and translate the supported subset."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

try:
    from .inspect_pe import PEFormatError, extract_runtime_function
    from .x64_to_arm64_aot import TranslationError, translate
except ImportError:  # Direct execution as: python tools/pe_aot_pipeline.py
    from inspect_pe import PEFormatError, extract_runtime_function
    from x64_to_arm64_aot import TranslationError, translate


def translate_pe_function(
    executable: str | Path,
    function_rva: int,
    max_function_size: int = 1 << 20,
) -> dict[str, Any]:
    """Extract and translate a single .pdata function; never execute its bytes."""
    extracted = extract_runtime_function(executable, function_rva, max_function_size)
    translated = translate(extracted["code"])
    return {
        key: value for key, value in extracted.items() if key != "code"
    } | {
        "translated_size": len(translated.machine_code),
        "translated_sha256": hashlib.sha256(translated.machine_code).hexdigest(),
        "translated_words": [f"0x{word:08X}" for word in translated.words],
        "source_map": [
            {"x64_offset": source_offset, "arm64_offset": index * 4}
            for index, source_offset in enumerate(translated.source_offsets)
        ],
        "machine_code": translated.machine_code,
        "inspection_mode": "read-only PE extraction and bounded AOT translation; output not executed",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("--function-rva", type=lambda value: int(value, 0), required=True)
    parser.add_argument("--output", type=Path, required=True, help="Write raw AArch64 machine-code bytes")
    parser.add_argument("--max-function-size", type=int, default=1 << 20)
    args = parser.parse_args(argv)

    try:
        result = translate_pe_function(args.executable, args.function_rva, args.max_function_size)
        args.output.write_bytes(result.pop("machine_code"))
    except (OSError, PEFormatError, TranslationError) as error:
        parser.exit(2, f"PE-to-AOT translation refused: {error}\n")

    print(json.dumps(result, indent=2))
    print(f"AArch64 bytes written to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
