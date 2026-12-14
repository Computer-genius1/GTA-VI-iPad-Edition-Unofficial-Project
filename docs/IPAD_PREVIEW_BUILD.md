# iPad Preview Build

This document defines the first public tester build for the current iPad compatibility prototype.

## Release intent

Publish an experimental iPadOS IPA so testers can validate the app shell and the current guest-compatibility diagnostics while development continues. This is not a playable Grand Theft Auto VI release.

## Included in the preview

- Current SwiftUI iPad app and guest x86-64 interpreter work.
- PE executable inspection, relocation, TLS callback, and import-binding diagnostics.
- Experimental guest entry-point startup attempt.
- Clear reporting of unsupported instructions and unresolved imports where available.

## Explicit limitations

- The supplied Windows/Xbox executable has not been demonstrated to reach game initialization or gameplay.
- The current prototype is not a complete Windows/Xbox compatibility layer.
- Direct3D 12 / Xbox graphics translation to Metal, audio, media, input, and broad platform API coverage remain incomplete.
- A successful app build or IPA export is not evidence that the game itself runs.

## Tester requirements

- iPadOS device supported by the project's deployment target.
- A signed build installed through an appropriate Apple provisioning method. An unsigned IPA is suitable as a build artifact but cannot be installed directly on an ordinary, non-jailbroken iPad.
- Testers should report device model, iPadOS version, app build identifier, and the exact diagnostic stage/error. Do not distribute the copyrighted game executable with the app.

## Preview acceptance checklist

- [ ] CI unit tests pass on the preview commit.
- [ ] iPad simulator build succeeds.
- [ ] Native iOS device target compiles.
- [ ] Unsigned IPA artifact is generated and retained.
- [ ] App launches on a physical iPad after signing.
- [ ] Tester can select the reference executable and view its verification/inspection results.
- [ ] Experimental startup diagnostics are captured without representing them as gameplay.

## Version label

**0.1.0-preview.1** — experimental compatibility prototype; not playable.
