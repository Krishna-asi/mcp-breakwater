# Security policy

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private reporting instead: open this repository's **Security** tab and choose **Report a vulnerability**.

Include the version, your operating system, the policy file, and the smallest message or command that shows the problem. Replace real secrets and personal data with made-up values.

We aim to acknowledge reports within 3 business days and to agree on a disclosure date with you. Reporters are credited unless they ask not to be.

## Supported versions

No version has been released yet. After the first release, fixes will go into the latest 0.x version.

## What counts

- A call that the policy should deny reaches the server.
- A supported PII or secret format reaches the client unmasked in `enforce` mode.
- A raw secret or PII value appears in the audit log.
- A held call proceeds without approval.

The limits listed in the threat matrix in [SPEC.md](SPEC.md) are known. Reports that show how to close one are welcome as normal issues.
