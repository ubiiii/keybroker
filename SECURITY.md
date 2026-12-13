# Security policy

keybroker is a **reference implementation** published for learning and
discussion. It is not production-hardened and has not had an independent
security review. Do not use it to protect real systems without your own
review. In particular, read "Limitations" in the README.

## Reporting a vulnerability

If you find a security issue, report it privately rather than opening a
public issue:

- use GitHub's "Report a vulnerability" (private vulnerability reporting) on
  this repository, or
- email the maintainer at the address on their GitHub profile.

Please include:

- the affected version or commit
- a description
- steps to reproduce or a proof of concept
- what you think the impact is

The maintainer tries to acknowledge reports within 7 days. This is a personal
project with no SLA.

## Scope

In scope:

- authentication bypass
- algorithm confusion
- replay
- policy bypass
- scope or TTL escalation
- secret or token leakage, including in logs
- denial of service that is cheap to trigger
- insecure defaults in the Terraform module or the Dockerfile

Out of scope:

- `cmd/fakeissuer` and `internal/testissuer`, which are deliberately insecure
  demo and test tools
- issues that need the operator to deliberately misconfigure keybroker, for
  example a policy rule matching `*`
- findings that only apply to running more than one instance, which is a
  documented limitation

## Supported versions

Only the latest commit on `main` gets fixes.
