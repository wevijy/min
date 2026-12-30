## What this changes

One paragraph. If it fixes an issue, write `Fixes #N`.

## How it was verified

What you measured, and how the difference is visible: a test that failed before
and passes now, or two runs of the same scene with one lever moved. For
anything statistical, say how many runs.

## Checklist

- [ ] `scripts/gate.sh rust` ends with `gate: PASS (rust)` on the last commit; CI does not run the tests on a pull request
- [ ] Android or `crates/min-ffi` only: `scripts/gate.sh android` passes, no lint baseline added
- [ ] Wire changes only: golden vectors cross-checked
- [ ] The diff is limited to what the change requires
