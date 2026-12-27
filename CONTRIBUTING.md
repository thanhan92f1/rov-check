# Contributing

Thanks for your interest in improving rov-check!

## Ground rules

* Open an issue first for larger changes so the approach can be discussed.
* Keep the public library API small and the CLI output stable; lint
  findings have stable `code` values that scripts may depend on.
* Every behaviour change needs a test. Tests must never touch the network:
  use the synthetic VRP files in `tests/fixtures/`.
* Cite the relevant RFC (6811, 9319, 6483) or the ASPA verification draft
  section when a check is based on a standard.

## Development

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
cargo test --no-default-features --features cli   # without the HTTP client
```

Use only documentation resources in tests and examples: ASNs 64496-64511
(RFC 5398), 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (RFC 5737) and
2001:db8::/32 (RFC 3849).

## Commit and PR style

* Write descriptive commit messages in the imperative mood.
* Update `CHANGELOG.md` under "Unreleased".
* CI (fmt, clippy, tests on Linux/macOS/Windows, MSRV, gitleaks) must be green.

By contributing you agree that your contributions are dual licensed under
MIT OR Apache-2.0, without any additional terms or conditions.
