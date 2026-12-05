# Security Policy

## Architectural Security Guarantees

Pit-Viper is designed with a **strict read-only agent boundary**:

- The agent contains **no** Web SSH, interactive PTY, arbitrary command execution, remote file management, NAT traversal, DDNS, or remote self-updater.
- Downlink control messages from the server to the agent are hardcoded to three read-only types (`ping`, `set_stream`, `update_probes`) and enforced by CI static checks (`scripts/check-agent-readonly.sh`).
- Public status page responses are projected through a backend read-only DTO whitelist that strips real IPs, hostnames, CPU models, container names, and raw probe targets.

## Supported Versions

| Version | Supported |
|---|---|
| `main` / `v0.1.x` | :white_check_mark: |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

If you discover a security vulnerability—especially anything that weakens the agent's read-only boundary, bypasses HMAC/nonce authentication, leaks private node metadata on the public status API, or compromises credential encryption—please report it privately:

1. Use GitHub's **Private Vulnerability Reporting** ("Security" tab → "Report a vulnerability" in `https://github.com/yourwayai/Pit-Viper/security/advisories/new`).
2. Include a clear description of the issue, reproduction steps or proof-of-concept, affected component (`server`, `agent`, `agent-lite`, or `deploy`), and any suggested mitigation.

We aim to acknowledge reports within 48 hours and provide an assessment and remediation timeline within 7 days.
