# Run every suite: `just test`
test:
    ./scripts/test-all.sh

vectors:
    bun vectors/generate.mjs

python:
    cd python && uv run pytest -q

ts:
    cd ts && bun test

rust:
    cd rust && cargo test

# Needs `rustup target add wasm32-unknown-unknown`
rust-wasm:
    cd rust && cargo check --target wasm32-unknown-unknown --features worker
