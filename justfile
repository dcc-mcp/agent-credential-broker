check: fmt lint test doc

fmt:
    cargo fmt --all -- --check

lint:
    cargo clippy --workspace --locked --all-targets -- -D warnings

test:
    cargo test --workspace --locked

doc:
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --locked --no-deps

contract-check:
    cargo test --workspace --locked --test contract
