# Contributing to Min

Русская версия: [CONTRIBUTING.ru.md](CONTRIBUTING.ru.md)

## Before you write code

Min is pre-release and moves fast. GitHub Issues hold the main known problems,
not everything the maintainers have planned. If you plan to work on something,
check there first and open an issue saying so, so two people do not fix the same
thing.

`ROADMAP.md` says where the project is heading and why. `docs/` explains how
things work. Some documents there carry a banner marking part of their content
as superseded — read the banner first; it names what replaced the claim.

## The gate

Every change must pass, at the final commit:

```bash
scripts/gate.sh rust     # fmt, mod check, SPDX, version, licenses, secret scan, RustSec advisories, clippy -D warnings, test --workspace
```

That one script is what a hook runs and what CI runs
(`.github/workflows/gate.yml`), so there is only ever one definition of "green".
On a pull request CI runs `scripts/gate.sh quick`, everything except the tests:
they are slow on its machines and run there only for a release. So run the full
gate yourself and say in the pull request that it passed. Individual stages: `scripts/gate.sh fmt|clippy|test`,
and `scripts/gate.sh android` for the Android half.

Install the hooks once:

```bash
scripts/install-hooks.sh   # sets core.hooksPath to the versioned .githooks/
```

The secret scan needs `gitleaks` installed; without it the gate fails.

`pre-commit` runs `scripts/gate.sh fast`: formatting of staged files, a check
that every `mod X;` has its file **in the git index**, SPDX headers, one
version everywhere, metrics no test reads, unseeded randomness in node code,
task numbers and other internal names in what a program prints, unit tests of
the scripts, license inventory, and a gitleaks scan of the staged diff. None of
it compiles anything, so it takes under a minute. The
module check exists because this project commits with explicit paths (the git
index is shared by everyone working in the same tree), and `git commit -- <path>` will happily
leave a newly created file untracked — a module declaration then builds fine
on your disk and breaks every fresh clone. It has happened. `pre-push` runs `gate.sh quick` for a
branch and the full Rust gate for a release tag, unless it has already passed on
the same tree, and then the supply-chain audit (`gate.sh supply`).

The test stage runs the whole workspace — `cargo nextest run --workspace` plus
doctests, which the gate runs (install `cargo-nextest`) — not `cargo check`,
and not `cargo test -p <crate>`. A narrow run has repeatedly missed breakage in
crates that merely consume a changed signature. If you touch a `pub`
signature, grep the call sites in `crates/*/tests/` too.

Android changes additionally need:

```bash
scripts/gate.sh android   # assembleDebug, unit tests, lintDebug, Compose register ceiling, APK ABIs
```

`lintDebug` must report **zero errors**. Do not add a lint baseline to make it
pass; fix the finding or explain why the rule does not apply.

## House rules

**Measure before and after.** A change that claims to fix behaviour should come
with a way to see the difference: a failing test that now passes, or two runs
of the same scene with one lever moved. "It should be better now" is not a
result. For anything statistical, run enough seeds that the difference is not
noise, and pin the numbers in the commit message.

**Check the premise before writing the fix.** Bug reports — ours included —
are frequently right about the symptom and wrong about the cause. If the
mechanism described cannot exist in the code as written, say so and correct
the record; that is a complete contribution.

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

**`TASK-123` or `design audit #7` in a comment** is a number in the maintainers'
own lists, which are not published. The comment has to make sense without it; do not add new ones.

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

Keep pull requests small and focused on one thing. An accepted one is applied to
`main` under your name and closed with a link to the commit, not merged with the
button.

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
