# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.0] - 2026-12-18

First stable release under the bare-swift stability policy (docs/stability.md). The public API is unchanged from 0.1.0.

### Changed
- CI now checks API stability against the latest tag on every pull request.
- Minimum toolchain raised to Swift 6.4 (`swift-tools-version: 6.4`), per [RFC-0044](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0044-swift-6.4-toolchain-floor.md). CI now builds and tests on Swift 6.4 on macOS and Linux. No source or API changes.

## [0.1.0] - 2026-05-06

### Added
- `XXHash.xxh32(_:seed:)`, `XXHash.xxh64(_:seed:)`, `XXHash.xxh3_64(_:seed:)`, `XXHash.xxh3_128(_:seed:)` — one-shot hash functions for all four xxHash variants. Wire-compatible with the C reference (`xxhsum`) and the `twox-hash` Rust crate.
- `XXHash.Digest32`, `XXHash.Digest64`, `XXHash.Digest3_64`, `XXHash.Digest3_128` — streaming value-typed digests (mutating `update(_:)`, non-mutating `finalize()`).
- `XXHash.Hash128` — 128-bit result struct with `high` / `low` UInt64 fields, big-endian `bytes`, and 32-char lowercase hex `description`.
- DocC documentation, full README example, NOTICE crediting upstream `twox-hash` and `Cyan4973/xxHash`.

### Limitations (out of scope for v0.1)
- XXH3 caller-provided custom secret. Defer to v0.2.
- Canonical big-endian byte forms for XXH32/XXH64. Native UInt return is sufficient for v0.1.
- SIMD specializations (SSE2/AVX2/NEON). Pure scalar in v0.1; algorithm constants unchanged when SIMD lands later.
- `swift.Hashable` / stdlib `Hasher` integration.
