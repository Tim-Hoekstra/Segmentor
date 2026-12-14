# Security Policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Instead, report
them privately through GitHub's private vulnerability reporting:

👉 https://github.com/Tim-Hoekstra/Segmentor/security/advisories/new

This creates a private advisory (GHSA) that only the maintainer can see. You
can include:

- what the problem is and which version/asset is affected
- steps to reproduce (PoC welcome)
- any suggested fix

You will get an acknowledgement here, and once a fix is ready we can publish
the advisory and give credit (if you want it).

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x (latest) | ✅ |
| older | ❌ |

## What counts

Segmentor is a TCP connect scanner. Things we consider vulnerabilities:

- remote or local code execution, memory safety issues
- bypass of the safety limits (`--rate`, `--concurrency`, `--retries`,
  `--passes`) that could hammer targets harder than requested
- crashes/panics triggered by crafted `--hosts`/`--subnets`/CLI input
- unexpected network traffic (e.g. contacting hosts outside the input list)
- supply-chain issues in our dependencies or release workflow

Things that are **not** security issues:

- "it found an open port" — that is the tool doing its job; only scan hosts
  you own or have written permission to test.
- reports about the beta Windows/macOS builds not working as expected — please
  use the normal issue tracker for those.
