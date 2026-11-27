# Contributing to maskd

Thank you for your interest in contributing to `maskd`!

## Prerequisites

- **Rust** `1.100+` (2024 Edition, with `cargo`, `clippy`, and `rustfmt`)
- **C++ Worker**: `cmake >= 3.16`, GCC/Clang with C++17 support, `git`, and OpenSSL dev headers (`libssl-dev`)
- **Optional (Admin UI)**: `rustup target add wasm32-unknown-unknown` and `wasm-bindgen-cli`
- **Optional (Postgres E2E)**: Docker or PostgreSQL 17+ (`MASKD_TEST_PG_URL`)

## Development Setup

1. Clone the repository:
   ```bash
   git clone https://github.com/2018wzh/maskd.git
   cd maskd
   ```

2. Build the C++ `opf-worker` (automatically fetches `privacy-filter.cpp` if `worker/opf-worker/third_party/privacy-filter.cpp` is absent):
   ```bash
   cmake -B worker/opf-worker/build -S worker/opf-worker -DCMAKE_BUILD_TYPE=Release
   cmake --build worker/opf-worker/build --target opf-worker -j $(nproc)
   ```

3. Build and test the Rust workspace:
   ```bash
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```

4. Check the WASM Admin UI crate:
   ```bash
   cargo check --manifest-path crates/maskd-admin-ui/Cargo.toml --target wasm32-unknown-unknown
   ```

   If modifying the Admin UI frontend (`crates/maskd-admin-ui`), rebuild the embedded bundle before testing `maskd-admin-api`:
   ```bash
   ./scripts/build-ui.sh
   ```

## Pull Request Checklist

- Ensure `cargo clippy --workspace --all-targets -- -D warnings` passes cleanly.
- Ensure `cargo test --workspace` passes (add unit or integration tests for new protocol rules, security checks, or storage changes).
- Never commit secrets, certificates, `.env` files, or personal filesystem paths in tests or configs.
- Keep commits focused and descriptive using Conventional Commits (e.g., `feat:`, `fix:`, `perf:`, `docs:`).
