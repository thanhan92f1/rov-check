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

## Usage

```console
$ rov-check validate --vrps vrps.json 192.0.2.0/24 AS64496
valid     192.0.2.0/24 AS64496: matched by 192.0.2.0/24-24 AS64496

$ rov-check validate --vrps vrps.json 192.0.2.0/25 AS64496
invalid   192.0.2.0/25 AS64496: too specific: 192.0.2.0/24-24 AS64496 allows at most /24

$ bgpdump -m rib.mrt | rov-check validate --url https://rp.example.net/json --format csv
```

`--vrps` takes the JSON written by `routinator vrps --format json` or the
`json` file of rpki-client; `--url` downloads it (for example from a
Routinator `/json` endpoint). Batch input lines may be `PREFIX ASN`,
`bgpdump -m` lines or BIRD `show route` lines. Exit status: 0 no Invalid
route, 1 at least one Invalid route (see `--fail-on`), 2 errors.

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
