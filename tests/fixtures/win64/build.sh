#!/usr/bin/env bash
# Rebuilds the self-built Win64 test fixtures. Requires the MinGW-w64 cross compiler
# (Ubuntu/Debian: apt-get install gcc-mingw-w64-x86-64).
set -euo pipefail
cd "$(dirname "$0")"
x86_64-w64-mingw32-gcc -O1 -nostdlib -ffreestanding -fno-asynchronous-unwind-tables \
  -fno-stack-protector -mno-stack-arg-probe -Wl,--entry=start -Wl,--subsystem,console \
  -Wl,--dynamicbase -Wl,--build-id=none -s \
  -o hello_console.exe hello_console.c -lkernel32
