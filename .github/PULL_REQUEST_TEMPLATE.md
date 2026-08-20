## What this changes

One paragraph. If it fixes a backlog line, name the ID.

## How it was verified

What you measured, and how the difference is visible: a test that failed before
and passes now, or two runs of the same scene with one lever moved. For
anything statistical, say how many runs.

## Checklist

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --all-targets -- -D warnings`
- [ ] `cargo test --workspace` (not `-p <crate>` — a narrow run misses breakage)
- [ ] Android only: `./gradlew assembleDebug testDebugUnitTest lintDebug`, zero lint errors, no baseline added
- [ ] Wire changes only: golden vectors cross-checked
- [ ] The diff is limited to what the change requires
