# Security policy

Lykoi is a security tool, so we take reports about its own security seriously. Thank you for helping keep it and its users safe.

## Supported versions

Lykoi is in early development. Release candidates of v0.1 are published for testing, and no version is supported for production use yet. Reports against the latest release candidate or the `main` branch are welcome.

| Version | Supported |
| --- | --- |
| Latest v0.1 release candidate and `main` | Fixes land here |
| Older release candidates | No |

This table will be updated with v0.1.0.

## Reporting a vulnerability

Please do not report security vulnerabilities through public issues, discussions or pull requests.

Use one of these private channels:

- **GitHub private vulnerability reporting** (preferred): open the [Security tab](https://github.com/lykoisec/lykoi/security) of this repository and choose "Report a vulnerability".
- **Email:** security@lykoi.app

Include as much of the following as you can:

- The affected component (API, connector, MCP server, CLI, portal, deployment files) and the commit or version.
- The type of issue (for example authentication bypass, injection, privilege escalation, prompt injection through log data).
- Steps to reproduce, a proof of concept, or the configuration needed.
- The impact as you understand it.

## What to expect

Lykoi is maintained by one person for now. As a guideline, not a guarantee:

- We acknowledge your report within 5 working days.
- We share an initial assessment within 15 working days.
- We keep you informed while we work on a fix, and agree on a disclosure date with you.
- We credit you in the advisory, unless you prefer to stay anonymous.

## Scope

In scope: the code and deployment files in this repository.

Out of scope: vulnerabilities in the tools Lykoi connects to (Wazuh, Prowler, Trivy, OpenCTI and others). Please report those to their own projects.
