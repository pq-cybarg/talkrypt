# sqlx-sqlite 0.8.6 — talkrypt vendor patch

This is a **local, source-patched copy of `sqlx-sqlite` 0.8.6**, applied to the
workspace via `[patch.crates-io]` in the root `Cargo.toml`. It is pulled only under
the `nym` feature (nym-sdk → sqlx 0.8.6 → sqlx-sqlite =0.8.6).

## Why it exists

The one change is a **dependency-range widening**, recorded in this fork's
`Cargo.toml` (the `# talkrypt force-patch (2026-06-20)` comment): the
`libsqlite3-sys` requirement is widened from `^0.30.1` to the same range upstream
sqlx-sqlite 0.9.0 uses, so this 0.8.6 build accepts **Arti's `libsqlite3-sys`
0.37** instead of forcing a second, conflicting `links = "sqlite3"` copy. That lets
nym-sdk (sqlx 0.8.6) and Arti (rusqlite 0.39 → libsqlite3-sys 0.37) share **one**
SQLite linkage — and that single shared copy is the talkrypt-patched
`third-party/libsqlite3-sys` whose bundled amalgamation is SQLite 3.54.1
(RUSTSEC-2026-0459 fixed in place; see its `TALKRYPT-PATCH.md`). No Arti downgrade.

## The patch

Range-only. The crate **source is otherwise verbatim sqlx-sqlite 0.8.6** — no Rust
code is changed, so the fork carries no security-relevant divergence of its own.
The `version` stays `0.8.6`.

## Scope

No known advisory affects sqlx-sqlite 0.8.6; the vendored-crate advisory gate
(`scripts/audit-vendored.sh`) scans this crate's name+version against RustSec on
every push so a future disclosure cannot silently escape the path-sourced lock
entry. Drop this fork once nym depends on an sqlx-sqlite whose `libsqlite3-sys`
range already admits 0.37+.
