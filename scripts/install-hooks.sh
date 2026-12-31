#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Point git at the versioned hooks in .githooks/.
# One command, and it survives clones because the hooks live in the repo.
set -euo pipefail
TREE="$(git rev-parse --show-toplevel)"
git -C "$TREE" config core.hooksPath .githooks
echo "hooks installed: core.hooksPath = .githooks"
echo "  pre-commit  scripts/gate.sh fast    (formatting and checks of the files, nothing is compiled)"
echo "  pre-push    scripts/gate.sh quick   (a branch) or rust (a release tag v*), then supply"
