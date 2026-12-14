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

Only the latest minor release receives security fixes.

## Scope

In scope: an edit, deletion, reordering or insertion that verifies as intact (with the key, or against a stored head); a secret that the default redaction should hide but writes; a crash or hang on a malformed log.

Out of scope (documented limitations): rewriting a whole unsigned log when no head was stored elsewhere; an attacker who holds the HMAC key; several processes writing one file.
