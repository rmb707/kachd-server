# Security Policy

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities, credentials, or operator secrets in public GitHub issues.

Report vulnerabilities privately using [GitHub Private Vulnerability Reporting](https://github.com/rmb707/kachd-server/security/advisories/new) or email `security@norfbay.com`.

## Operator Security Defaults

- Hardened non-root Docker runtime (`uid 10001`, read-only rootfs, `cap_drop: [ALL]`, `no-new-privileges`)
- Hardened `systemd` unit (`self-host/kachd.service`)
- Argon2id password hashing + optional OIDC (PKCE + RFC 9207)
- OpenMLS Delivery Service stores only ciphertext envelopes and padded attachment blobs for private DMs

See [docs/ENCRYPTION.md](docs/ENCRYPTION.md) for full details.
