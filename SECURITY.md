# Security policy

## Scope

This repository is currently a nonfunctional library scaffold and is not
intended for production use. Security reports about the future parser must
consider untrusted filter-list input, malformed UTF-8 or syntax, excessive
allocation or CPU use, source-span integrity, and differences between strict
and tolerant parsing.

Dependency and CI workflow issues are also in scope, including unsafe-code
introductions, supply-chain pinning, and release configuration when those
surfaces are added.

## Reporting

Do not open a public issue containing an unpatched exploit or sensitive
evidence. Use GitHub's private vulnerability reporting facility for this
repository when it is enabled. Otherwise, contact the repository maintainers
through a private channel listed on the GitHub organization or repository.

Include:

- affected revision and environment;
- a minimal input or reproduction;
- expected and observed behavior;
- resource or confidentiality impact; and
- a proposed mitigation, if known.

Do not publish test cases, proof-of-concept data, or advisories until the fix
and coordinated disclosure are agreed.

## Production status

No parsing, conversion, or validation code exists in this scaffold. A future
release must establish supported versions, response expectations, and a
security review process before it is recommended for untrusted production
input.
