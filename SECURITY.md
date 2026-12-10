# Security policy

## Scope

This library parses, generates, converts, and validates untrusted filter-list
input. Reports must consider malformed UTF-8 or syntax, excessive allocation
or CPU use, source-span integrity, compatibility metadata, conversion
trust boundaries, and differences between strict and tolerant parsing.

Dependency and CI workflow issues are also in scope, including unsafe-code
introductions, supply-chain pinning, and release configuration when those
surfaces change.

## Supported versions

Only the latest stable crates.io release receives security fixes. Beta
releases are unsupported prereleases, and older stable releases are not
automatically eligible for backports. The production-readiness and support
review in the release pull request remains a prerequisite for the first
public release.

| Version | Security support |
| --- | --- |
| Latest stable release | Yes |
| Beta prereleases | No |
| Older stable releases | No |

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

## Production review

Before the first release, the maintainers must review implemented behavior
against the documented implementation-status matrix, supported inputs,
resource limits, source-span contract, dependency surface, and public API
stability. That review does not expand the latest-stable-only support policy.
