#!/usr/bin/env bash
# Runs the three suites. Each one loads vectors/vectors.json, so they all pass the same cases.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== vectors (regenerate and check nothing changed)"
bun vectors/generate.mjs
git diff --exit-code -- vectors/vectors.json

echo "== python"
(cd python && uv run pytest -q)

echo "== typescript"
(cd ts && bun install --frozen-lockfile >/dev/null && bun test && bunx tsc --noEmit)

echo "== rust"
(cd rust && cargo test --quiet)

echo "all suites passed"
