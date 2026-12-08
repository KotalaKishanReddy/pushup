# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` | Yes |

## Security Model & Defaults

* **Localhost Binding:** `pushup start` binds to `127.0.0.1` by default and refuses non-loopback `--bind` addresses unless `--allow-remote` is explicitly passed. When running in Docker, always publish ports to `127.0.0.1` (`-p 127.0.0.1:8080:8080 -p 127.0.0.1:8081:8081`) so the unauthenticated proxy port is not exposed externally.
* **TLS Verification:** Upstream TLS certificates are verified against WebPKI roots by default. Use `--insecure` only in controlled test environments.
* **Loopback SSRF Guard:** By default, proxy requests targeting loopback or link-local IP addresses are blocked when bound remotely unless `--allow-loopback-upstream` is enabled.
* **UI & API Authentication:** Protected by a `0600` Bearer token (`<data_dir>/auth.token`), single-use bootstrap exchange, `HttpOnly; SameSite=Strict` 24-hour sessions, `X-CSRF-Token` validation, and `Host`/`Origin` checks.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories (`https://github.com/KotalaKishanReddy/pushup/security/advisories/new`) rather than opening a public issue. Include reproduction steps, affected version, and impact.
