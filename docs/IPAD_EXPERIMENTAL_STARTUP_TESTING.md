# iPad experimental startup testing

This project currently builds an **unsigned** iOS app. The CI workflow packages the device build as an unsigned IPA archive for convenience, but that archive is **not installable on a normal iPad until it is signed** with a valid iOS development identity and provisioning profile, or re-signed by a trusted sideloading workflow.

## What the current app can test

1. Install and open the VictoriaProbe app after signing.
2. Tap **Select executable** and choose an authorized game_scarlett_master.exe copy in Files.
3. Wait for PE inspection to finish.
4. Review the PE headers, imports, TLS metadata, and executable entry-point bytes.
5. Tap **Attempt guest startup (experimental)**.
6. Copy the diagnostic result. It reports either the bounded interpreter return or the exact stage/error where the probe stopped.

This is a guest interpreter experiment. It does not execute Windows native code, emulate the complete Windows/Xbox runtime, translate Direct3D 12 to Metal, or establish that GTA VI is playable.

## Signing and installation

The GitHub Actions artifact named victoria-probe-ios-unsigned-ipa contains an unsigned IPA. Sign it using an Apple development certificate and a provisioning profile that includes the target iPad, or use a trusted sideloading tool that signs apps with an identity you control. An unsigned archive alone cannot be installed by tapping it in Files.

Do not share private signing certificates, passwords, or provisioning secrets in repository source or chat. If CI signing is later configured, use encrypted repository secrets and a profile scoped to the intended test devices.

## Required evidence before calling it ready

- A signed package is produced and installed on the physical iPad.
- The app opens on that device.
- The selected executable's SHA-256 matches the inspected file.
- The real executable completes guest image mapping and relocations.
- TLS callbacks execute and return successfully.
- Import binding results are captured, with unresolved imports clearly reported.
- The guest entry point is actually reached; the report records the first stop reason and guest instruction count.
- A successful interpreter return is still not equivalent to playable gameplay. Gameplay requires a functioning runtime, graphics, input, audio, filesystem, threading, and platform-service compatibility.