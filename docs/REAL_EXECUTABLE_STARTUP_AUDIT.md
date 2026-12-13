# Supplied Executable: Real Startup Audit

This audit records a static inspection of the user-supplied `game_scarlett_master.exe`.
The executable itself is intentionally **not** committed to this repository.

## Input identity

- File size: 120,181,760 bytes
- SHA-256: `e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993`
- Format: PE32+ / AMD64 (`0x8664`), Windows GUI subsystem
- Preferred image base: `0x140000000`
- SizeOfImage: `0x0B06D000`
- Entry point RVA: `0x056A1EC8` (preferred VA `0x1456A1EC8`)
- Section count: 10

## Stage 1 — relocation preflight

The actual base-relocation directory was parsed from the supplied executable:

| Property | Observed value |
|---|---:|
| Directory RVA | `0x0AF41000` |
| Directory size | 1,221,456 bytes |
| Relocation blocks | 2,763 |
| Relocation entries | 599,676 |
| DIR64 entries | 598,282 |
| ABSOLUTE padding entries | 1,394 |
| Other relocation types | 0 |
| Unique DIR64 targets | 598,282 |

All 598,282 DIR64 targets were checked against the executable's section mapping and have eight bytes of file-backed target data. Target distribution:

- `.rdata`: 539,979
- `.data`: 58,301
- `.tls`: 2

A separate arithmetic validation using a guest base of `0x140100000` (a `+0x100000` delta) found no target-address mapping failures and no 64-bit relocation-value overflow. The resulting 4,786,256 patch bytes fit the runtime overlay's 8 MiB cap. The directory, block count, and entry count also fit the current loader's 2 MiB / 65,536 block / 1,000,000 entry limits.

**Important:** This is an independent preflight against the real file, not yet a recorded successful run of `PEGuestRelocationLoader.apply` against this file inside the Swift runtime. Stage 1 remains pending that execution-level confirmation.

## Stage 2 — TLS startup preflight

The actual PE TLS directory is present:

- Directory RVA: `0x06771DD0`, size 40 bytes
- TLS template VA range: `0x14AF3D000–0x14AF3E480` (5,248 bytes)
- Zero-fill size: 0
- TLS index VA: `0x146E08B2C`
- Callback array VA: `0x146791A18`

It contains two callbacks:

1. RVA `0x055DD4F4` (preferred VA `0x1455DD4F4`)
2. RVA `0x055E2EBC` (preferred VA `0x1455E2EBC`)

Disassembly of both callback entry paths shows that for `DLL_PROCESS_ATTACH` (reason 1), each takes an early return path. The first checks for reason 2 and branches directly to `ret` when it is not a thread-attach notification. The second checks reasons 3 and 0, then branches to its cleanup/return path for reason 1. The first callback is therefore extremely short on initial process attach; the second has a small register-save/restore prologue and cleanup path before returning.

Both callback RVAs are within the current entry-point code-window lookback (less than 1 MiB before the entry point), so the existing bounded code-window planner should be able to fetch them from the same executable window.

The load-configuration directory is 312 bytes and contains a security-cookie pointer at VA `0x1467E2038`.

**Important:** The TLS template/callback pointers have been statically inspected, but the actual callbacks have not yet been executed by `PEEntryPointExecutionProbe` / `X64Sandbox` against this file. Stage 2 remains pending that execution-level confirmation.

## Next execution gate

Run the supplied file through the app's actual Swift pipeline and record, in order:

1. Successful sparse guest image creation.
2. Exact relocation report (2,763 blocks / 599,676 entries / 598,282 DIR64 applied / 1,394 ABSOLUTE padding).
3. TLS block and index initialization.
4. Both callbacks returning successfully for process attach, with the stack pointer restored after each.
5. Only then attempt the executable entry point.

Do not mark either stage complete based only on this static audit or synthetic fixtures.
