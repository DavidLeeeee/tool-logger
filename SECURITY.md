# Security policy

tool-logger is evidence: a bug that lets a log be changed without `tool-logger verify` noticing is a security vulnerability.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting instead:
**Security → Report a vulnerability** on this repository.

Include, if you can: the tool-logger version and Python version, the configuration involved, code that
reproduces the problem, and what you expected.

You will get a first answer within 7 days. Fixes are released as a patch version of the latest minor
release, with a GitHub Security Advisory (and a CVE when appropriate). Reporters are credited unless they
ask not to be.

## Supported versions

| Version | Security fixes |
| --- | --- |
| Latest 1.x minor release | Yes |
| Previous 1.x minor release | Yes, for 6 months after the next minor release |
| Older releases (all 0.x: they have known bypasses, listed in the CHANGELOG) | No: upgrade |

- **Python:** every CPython version from 3.11 that has not reached its end of life. Support for a
  Python version ends with the first minor release after its end of life.
- **Deprecation:** before anything in the public API is removed, it raises `DeprecationWarning` for at
  least one minor release and at least three months; it is removed only in a new major version.

## Scope

In scope: an edit, deletion, reordering or insertion that verifies as intact (with the key, or against a stored head); a secret that the default redaction should hide but writes; a crash or hang on a malformed log.

Out of scope (documented limitations): rewriting a whole unsigned log, swapping in another log, or cutting the end of the newest file, when no head was stored elsewhere; an attacker who holds the HMAC key; writers whose clocks disagree about the date (`{date}`).
