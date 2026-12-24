# Contributing to Min

Русская версия: [CONTRIBUTING.ru.md](CONTRIBUTING.ru.md)

## Before you write code

Min is pre-release and moves fast. Once the repository is published, the
**single source of truth for what is open** is GitHub Issues — not
`ROADMAP.md`, and not the git log. If you plan
to work on something, check there first and say so, so two people do not fix
the same thing.

`ROADMAP.md` says where the project is heading and why. `docs/` explains how
things work. Some documents there carry a banner marking part of their content
as superseded — read the banner first; it names what replaced the claim.

## The gate

Every change must pass, at the final commit:

```bash
scripts/gate.sh rust     # fmt, mod check, SPDX, task files, licenses, secret scan, RustSec advisories, clippy -D warnings, test --workspace
```

That one script is what a hook runs and what CI will run once CI exists —
there is no `.github/workflows` at all today (`PROD-CI-GATE`) — so there is only ever
one definition of "green". Individual stages: `scripts/gate.sh fmt|clippy|test`,
and `scripts/gate.sh android` for the Android half.

Install the hooks once:

```bash
scripts/install-hooks.sh   # sets core.hooksPath to the versioned .githooks/
```

The secret scan needs `gitleaks` installed; without it the gate fails.

`pre-commit` runs `scripts/gate.sh fast`: formatting of staged files, a check
that every `mod X;` has its file **in the git index**, SPDX headers, task
files, license inventory, and a gitleaks scan of the staged diff. None of it compiles anything —
about 2.6 seconds. The
module check exists because this project commits with explicit paths (the git
index is shared by everyone working in the same tree), and `git commit -- <path>` will happily
leave a newly created file untracked — a module declaration then builds fine
on your disk and breaks every fresh clone. It has happened. `pre-push` runs the full Rust gate and then the supply-chain audit
(`gate.sh supply`); while the project has no remote that hook is dormant, so run `scripts/gate.sh rust` yourself before calling work done.
Whether the remote exists is stated once, in `ROADMAP.md`, and re-checked with
`git remote -v` — not asserted again here.

The test stage runs the whole workspace — `cargo nextest run --workspace` plus
doctests, which the gate runs (install `cargo-nextest`) — not `cargo check`,
and not `cargo test -p <crate>`. A narrow run has repeatedly missed breakage in
crates that merely consume a changed signature. If you touch a `pub`
signature, grep the call sites in `crates/*/tests/` too.

Android changes additionally need:

```bash
scripts/gate.sh android   # assembleDebug, unit tests, lintDebug, Compose register ceiling
```

`lintDebug` must report **zero errors**. Do not add a lint baseline to make it
pass; fix the finding or explain why the rule does not apply.

## House rules

**Measure before and after.** A change that claims to fix behaviour should come
with a way to see the difference: a failing test that now passes, or two runs
of the same scene with one lever moved. "It should be better now" is not a
result. For anything statistical, run enough seeds that the difference is not
noise, and pin the numbers in the commit message.

**Check the premise before writing the fix.** Bug reports — including ones in
this repository's own backlog — are frequently right about the symptom and
wrong about the cause. If the mechanism described cannot exist in the code as
written, say so and correct the record; that is a complete contribution.

**Keep the diff surgical.** Change what the task requires. Do not reformat
adjacent code, do not rename things you happen to dislike, and do not fix
unrelated dead code — mention it instead, or open a separate change.

**Wire changes need golden vectors.** Anything that alters bytes on the wire is
not done until it is cross-checked: against python-rns for Reticulum and LXMF
framing (the classic crypto suite is rejected on the wire), and against
Min-internal vectors for the `0x02` AEAD suite. Byte constants go in as
integer literals (`&[0x00, 0x01]`), never as strings — a trailing space in a
domain separator is invisible in review and fatal at runtime.

**No `println!` in library code.** Use `tracing`. Tests may print.

**Errors:** `thiserror` in libraries, `anyhow` in binaries.

**Async:** never block the Tokio runtime — no `std::thread::sleep`, no
synchronous database or HTTP calls in async context.

**No magic numbers.** Named constants in one module, or configuration.

## Commits and pull requests

Conventional commits: `feat(scope): …`, `fix(scope): …`, `refactor(scope): …`,
`docs(scope): …`, `chore(scope): …`.

Write the commit body for someone who will read it in a year while trying to
understand why the code looks like this. What was measured, what was rejected
and why, and what limitation remains — those are worth more than a restatement
of the diff.

Commit with explicit paths (`git commit -- path/one path/two`). The git index
is shared across the whole working tree, and a bare `git commit` will sweep in
whatever else happens to be staged.

Keep pull requests small and focused on one thing.

## What will not be merged

- Dependencies on Reticulum crates published by BeechatNetworkSystemsLtd, or
  interfaces to their hardware. Their licensing is fine; their products are
  aimed in part at military use, and a civilian messenger should not be built
  on that stack. Reasoning: `docs/threat-model-and-defense-layers.md`.
- Military, surveillance, tactical, or AI-training features — MAVLink,
  ATAK/CoT, tactical-radio interfaces and the like. Declined, not deferred.
- Replacing the post-quantum hybrid on the wire with a classical-only suite
  for compatibility. The hybrid is the baseline.
- Telemetry or analytics of any kind.
- Relaying other people's traffic without telling the user, or without the
  battery and mobile-data limits. The app relays by default and says so.

## Licensing of contributions

By submitting a contribution you agree that it is licensed under Apache-2.0,
as stated in section 5 of `LICENSE`.
