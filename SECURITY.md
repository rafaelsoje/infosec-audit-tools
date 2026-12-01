# Security Policy

## Supported Versions

Security fixes and parser updates are maintained on the default `main` branch and the latest tagged release.

| Version | Supported |
| ------- | --------- |
| Latest (`main` / `v1.0.x`) | Yes |
| Older releases | No |

## Ethical Use & Scope

All tools in this repository are strictly intended for defensive auditing, authorized security assessments, and controlled lab validation. Never run active probes against systems without explicit written authorization from the asset owner.

## Reporting a Vulnerability

If you identify a security vulnerability in any module in this repository (such as unsafe deserialization, SSRF edge cases, credential leakage, or dependency issues), please report it privately rather than opening a public issue.

- **Email**: contato@rafaelsoje.com
- **GitHub Security Advisories**: Use the "Report a vulnerability" option under the **Security** tab of this repository.

Please include:
1. Affected module path and Python version.
2. Steps to reproduce or minimal test case.
3. Security impact assessment and suggested fix, if available.

Reports are acknowledged within 72 hours, and verified vulnerabilities are prioritized for remediation and coordinated disclosure.
