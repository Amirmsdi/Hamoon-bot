# Karvar API reference material (read-only)

| File | Version | Status in architecture v6 |
|---|---|---|
| `../../api.pdf` (project root, left in place) | 1.0.4 | **Authoritative** for what may be implemented |
| `swagger-1.0.9.json` | 1.0.9, fetched 2026-11-11 from `https://karvar.artadata.ir/swagger.json` | Reference only. Endpoints/codes that appear only here are **not** implemented until officially confirmed |

Checksums: `SHA256SUMS` (path of `api.pdf` is relative to the project root).

Only `login`, `submit-key` (without `mobile`) and `verify-otp` are in scope.
`refresh`, `resend-otp`, `key-list` must not be implemented, not even behind a flag.
No error code or error-body parser exists until the official error schema is received.
