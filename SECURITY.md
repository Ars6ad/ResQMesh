# Security Policy

> **Project status:** Phase 0 (design & specification). ResQMesh is a portfolio/research project built with synthetic data only. It is **not** deployed for real emergency response and must **not** be relied upon in place of official emergency services (call **112** in India).

## Supported Versions

Only the latest commit on the default branch is maintained during active development.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities, cryptographic flaws, or leaked keys.

- Use GitHub **Private Vulnerability Reporting** (Security Advisories) once the repository is published, or contact the repository owner privately.
- Include: affected component/file, reproduction steps, impact, and suggested fix if known.

## Security Boundaries & Known Gaps

See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) and [`docs/KNOWN_LIMITATIONS.md`](docs/KNOWN_LIMITATIONS.md) for documented residual risks and deferred 24-hour MVP controls.

## Never Commit

- Signing keys, keystore files (`.jks`, `.keystore`), district private keys, or API secrets.
- Real victim data, real phone numbers, or real disaster coordinates (use synthetic data only).
