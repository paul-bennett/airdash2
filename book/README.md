# The Airdash Book

This directory contains the source for **The Airdash Book**, built with [mdBook](https://rust-lang.github.io/mdBook/).

## Preview Locally

Install `mdbook` (via `brew install mdbook`, `cargo install mdbook`, or a prebuilt release binary) and run:

```bash
mdbook serve book --open
```

To build static HTML into `book/book/`:

```bash
mdbook build book
```

## Authoring Guidelines

- Keep `book/src/SUMMARY.md` in sync with all chapter files (`create-missing = false` is enforced in `book.toml`).
- Every complete YAML configuration example in the book should be valid under `airdash-server --check-config`.
- Prefer linking to canonical examples in `examples/` and source modules under `packages/` rather than duplicating long listings that can drift.
