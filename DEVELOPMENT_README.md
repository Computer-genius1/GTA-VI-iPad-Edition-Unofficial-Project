# Development guide

The active project is a native iPad compatibility-runtime research effort. The former Godot/GDScript city prototype has been removed from the current source tree.

## Main components

- `ios/VictoriaProbe`: native SwiftUI/Metal iPad app and bounded guest-runtime experiments.
- `tools`: read-only PE inspection, bounded x86-64 analysis, and experimental translation utilities.
- `tests`: synthetic Swift and Python regression tests.
- `docs`: executable assessments, compatibility notes, architecture, and milestone tracking.

## Development priorities

Work should move toward executing verified portions of the supplied executable's real startup path. Prioritize guest CPU semantics, Win64 ABI behavior, memory allocation/mapping, and the exact runtime imports reached during startup. Graphics translation and platform services remain major outstanding work.

Do not count diagnostic output, synthetic tests, or a standalone demo scene as GTA VI gameplay. No playable GTA VI session has been demonstrated on iPad.

## Build and validation

Use the Xcode project at `ios/VictoriaProbe/VictoriaProbe.xcodeproj` for the native iPad app. Run the repository's Python tests with the documented workflows and scripts. The CI-produced unsigned IPA is a diagnostic/runtime probe, not a playable game and requires signing before installation.

## Legal and safety boundaries

Use authorized inputs and public technical documentation. Do not redistribute proprietary game files, assets, or source code, and do not implement DRM circumvention. This unofficial research project is not affiliated with or endorsed by Rockstar Games or Take-Two Interactive.
