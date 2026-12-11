# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this repository is

A fork of KeePassXC (C++20/Qt) that contains an unofficial **Rust rewrite** in [rust/](rust/). Active development is the Rust workspace; the C++ tree (`src/`, `tests/`, CMake) is kept as a **reference implementation** and its test databases in [tests/data/](tests/data/) are used by the Rust compatibility tests. Unless a task explicitly concerns the C++ code, work in `rust/`. Commits touching the Rust code are prefixed `rust: `.

[rust/README.md](rust/README.md) (in French) is the user-facing doc: feature/compat matrix, security model, CLI usage, roadmap.

## Rust workspace (`rust/`)

### Commands (run from `rust/`)

```sh
cargo test --workspace                      # all tests, incl. compat tests on ../tests/data
cargo test -p kpx-core --test compat format400   # single integration test
cargo test -p kpx-core kdbx::                     # unit tests matching a path
cargo fmt --all --check                     # rustfmt, max_width = 120
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo deny check                            # advisories/licenses/sources (deny.toml)
cargo build --release                       # target/release/kpx and target/release/keepassxc-rust
cargo run -p kpx-cli -- ls -R vault.kdbx
cargo run -p kpx-gui
```

CI ([.github/workflows/rust.yml](.github/workflows/rust.yml)) runs fmt, clippy with `-D warnings`, cargo-deny, and tests on Linux/Windows/macOS, all with `--locked` — so clippy warnings fail CI and `Cargo.lock` must be committed when dependencies change. Linux GUI builds need `libfontconfig1-dev libxkbcommon-dev`. Tags `rust-v*` produce portable release artifacts.

Dependencies are built with `opt-level = 3` even in dev/test profiles because Argon2/AES-KDF are unusably slow otherwise; tests that create databases use a cheap KDF (see `fast_kdf()` in [compat.rs](rust/crates/kpx-core/tests/compat.rs)).

### Crates

- **kpx-core** — the engine; the other two crates are thin front-ends over it.
  - [kdbx.rs](rust/crates/kpx-core/src/kdbx.rs): binary container. `open`/`read` detect version (`probe_version`) and dispatch to `read_v4` / `read_v3` (KDBX 2.x/3.1); `save`/`write` always emit KDBX 4.1 (KDBX 3 inputs are upgraded to 4.1 + Argon2id). `save` is atomic (temp file, fsync, rename; 0600 on Unix).
  - [crypto.rs](rust/crates/kpx-core/src/crypto.rs): `Cipher` (AES-256, ChaCha20, Twofish), `Kdf` (Argon2id/d, AES-KDF), inner random stream; [variant.rs](rust/crates/kpx-core/src/variant.rs): KDBX VariantDictionary (KDF params).
  - [xml.rs](rust/crates/kpx-core/src/xml.rs): minimal hardened DOM (`Node`) over quick-xml — no DTDs, bounded depth/element count, zeroized text.
  - [kdbx_xml.rs](rust/crates/kpx-core/src/kdbx_xml.rs): maps the `Node` tree ⇄ the data model in [model.rs](rust/crates/kpx-core/src/model.rs) (`Database`, `Meta`, `Group`, `Entry`, history, attachments, auto-type, custom data).
  - **Round-trip preservation:** `Entry`, `Group` and `Meta` carry an `extra: Vec<Node>` holding XML elements the model doesn't understand, written back on save. When adding support for a new KDBX field, parse it out of `extra` explicitly rather than dropping it; never discard unknown data.
  - [keys.rs](rust/crates/kpx-core/src/keys.rs): `CompositeKey` (password + key file; XML v1/v2, raw 32-byte, 64-hex, hashed arbitrary file). [secret.rs](rust/crates/kpx-core/src/secret.rs): `SecretString`/`SecretBytes` (zeroize on drop, redacted `Debug`) and `ct_eq` constant-time compare.
  - [generator.rs](rust/crates/kpx-core/src/generator.rs): password and diceware generator; embeds `share/wordlists/eff_large.wordlist` via `include_str!` (path relative to the repo root, outside `rust/`).
- **kpx-cli** — `kpx` binary (clap). Single file [main.rs](rust/crates/kpx-cli/src/main.rs).
- **kpx-gui** — `keepassxc-rust` desktop app in Slint. UI in [ui/app.slint](rust/crates/kpx-gui/ui/app.slint), compiled by [build.rs](rust/crates/kpx-gui/build.rs) with the `fluent-dark` style (forced dark theme; design tokens in the `Theme` global); Rust glue in [main.rs](rust/crates/kpx-gui/src/main.rs). Licensed GPL-3.0-only (Slint), unlike the rest (GPL-2.0 OR GPL-3.0).

### Security rules that the code enforces (keep them)

- `unsafe_code = "forbid"` workspace-wide. Only kpx-gui relaxes it to `deny`, solely so the Slint-generated module (`slint::include_modules!()`) can opt out with `#[allow]`. Don't add `unsafe` elsewhere.
- Clippy denies `dbg!` and warns on `unwrap`/`expect`/`panic`/indexing — use `Result` and `.get()`. Test files opt out with a crate-level `#![allow(...)]` (see compat.rs).
- Every secret (passwords, keys, decrypted payload, XML text) goes in a zeroizing type with a redacted `Debug`.
- Verify header SHA-256, header HMAC and per-block HMAC **before** interpreting decrypted bytes; compare MACs in constant time.
- Bound everything read from a file: header field sizes, payload size, KDF memory/iterations, decompressed size, binary size, XML depth/element count (constants at the top of `kdbx.rs`, `kdbx_xml.rs`, `xml.rs`).
- Never accept the master password via argv or environment variables: no-echo prompt, or stdin for scripts.
- No network access, no telemetry, no config file (portable app). Sole exception: kpx-gui remembers the last opened database path in `keepassxc-rust.recent` next to the executable (path only — never a key file or secret).
- `missing_docs` is warned in kpx-core: document public items.

## C++ reference tree

Only relevant when comparing behaviour with the original or touching the upstream code. From [.github/copilot-instructions.md](.github/copilot-instructions.md):

- Configure/build: `cmake --preset x64-debug` then `cmake --build --preset x64-debug`.
- Tests: `ctest -j <n>` from the build dir; single test `ctest -R <TestName> -V` (QTest, sources in `tests/` and `tests/gui/`).
- Format before committing: `cmake --build . --target format` (clang-format). Translations: `python ./release-tool.py i18n lupdate`.
- Layout: `src/core` (Database/Group/Entry), `src/format` (KDBX readers/writers — e.g. `Kdbx4Reader.cpp` is the reference for the Rust `read_v4`), `src/crypto`, `src/gui`, integrations in `src/browser`, `src/sshagent`, `src/fdosecrets`, `src/keeshare`, `src/quickunlock`.
- `src/crypto` and `src/format` are security-sensitive: no algorithm-changing refactors without expert review; add tests to existing files in `tests/`.
