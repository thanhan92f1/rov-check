# Security policy

## Supported versions

Only the latest released version receives fixes.

## Reporting a vulnerability

Please do **not** open a public issue for security problems.
Report them privately through GitHub's
[private vulnerability reporting](https://github.com/thanhan92f1/rov-check/security/advisories/new)
("Security" tab, "Report a vulnerability").

You can expect an initial answer within a week. Please include the command
line, a (redacted) excerpt of the VRP JSON and the output.

rov-check parses VRP data and route dumps that may come from third parties.
Crashes, hangs, excessive memory use or wrong validation results caused by
crafted input are considered security issues.
