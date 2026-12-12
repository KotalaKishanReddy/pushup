# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.1.x` | Yes |
| `1.0.x` | Security fixes only |

## Security Model & Defaults

* **Separated Proxy & Control-Plane Bindings:** `pushup start` binds both `--proxy-bind` and `--ui-bind` (or `--bind`) to `127.0.0.1` by default and refuses non-loopback addresses unless `--allow-remote` is explicitly passed. When running in Docker, always publish ports to `127.0.0.1` (`-p 127.0.0.1:8080:8080 -p 127.0.0.1:8081:8081`) so the unauthenticated forward proxy port is not exposed externally.
* **Remote access:** There is no built-in TLS for the Web UI and no proxy authentication — both are designed for trusted local/lab networks. For any remote use, front the UI with an SSH tunnel or TLS terminator and never expose port `8080` beyond a trusted network segment.
* **Connection-Time DNS/IP Policy Engine (`PolicyResolver`):** Both the live proxy (`PushupHttpHandler`) and active `ReplayClient` / `FuzzerEngine` resolve hostnames and validate every resolved IP at connection time via `PolicyResolver`. When `--allow-remote` is enabled without `--allow-loopback-upstream`, connections to loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), RFC1918/ULA private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), CGNAT (`100.64.0.0/10`), multicast, unspecified, and IPv4-mapped IPv6 equivalents are rejected before TCP connect.
* **Active Testing Scope Enforcement:** `POST /api/replay` and `POST /api/fuzzer/runs` validate targets against the active `ScopeRule` list and return `403 Forbidden` for out-of-scope targets unless `allow_out_of_scope: true` is explicitly passed.
* **UI & API Authentication:** Protected by a `0600` Bearer token on Unix (`<data_dir>/auth.token`; default ACLs on Windows), single-use bootstrap exchange, `HttpOnly; SameSite=Strict` 24-hour sessions, constant-time token and `X-CSRF-Token` verification (`ct_eq`), and `Host`/`Origin` checks.
* **Storage & Key Permissions:** Data directory (`0700`) and root CA private key / auth token (`0600`) are restricted to the owning user on Unix.
* **Export Redaction:** `pushup export --redact-headers authorization,cookie,set-cookie` scrubs sensitive headers to `[REDACTED]` in Apache Parquet output and records redacted header names and a `BLAKE3` digest in `<out>.manifest.json`.
* **TLS Verification:** Upstream TLS certificates are verified against WebPKI roots by default. Use `--insecure` only in controlled test environments.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories (`https://github.com/KotalaKishanReddy/pushup/security/advisories/new`) rather than opening a public issue. Include reproduction steps, affected version, and impact.
