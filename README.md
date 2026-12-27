# rov-check

Check BGP announcements against RPKI data **before** you announce them.

`rov-check` reads the Validated ROA Payload (VRP) JSON exported by RPKI
relying-party software (Routinator, rpki-client) and answers three questions
offline:

1. Would `(prefix, origin AS)` be **Valid**, **Invalid** or **NotFound** under
   Route Origin Validation (RFC 6811)?
2. Do the ROAs of an AS follow current best practice (minimal ROAs, no loose
   `maxLength`, RFC 9319)?
3. If the data contains ASPA objects: would an AS path pass ASPA verification
   (draft-ietf-sidrops-aspa-verification)?

> Status: under development. See the CHANGELOG for what is implemented.

## Why

Operators usually find out that a ROA is wrong when a route is already being
dropped. Routinator ships a `validate` command, but it needs a full,
synchronised local cache; many people only have the published JSON of a public
validator or a file from a colleague, and want a single static binary that can
be run in CI before a change window. RFC 9319 (BCP 185) additionally asks
tooling to warn about `maxLength` because loose ROAs enable forged-origin
sub-prefix hijacks.

## License

Licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
* MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
