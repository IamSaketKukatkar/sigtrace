# Changelog

## 0.1.0 - 2026-12-24

First release.

- Inputs: HAR 1.2 files and mitmproxy-style JSON, robust to huge files,
  malformed entries, base64/binary bodies, duplicate headers, HTTP/2
  pseudo-headers, CRLF and BOM.
- Field classification across N captures (each input file is treated as one
  session): constant, per-session, timestamp (seconds/ms/ISO with measured
  skew), counter, random (entropy and alphabet), and derived.
- Encoding peeling: base64/base64url, hex, URL-encoding, JWT (header and
  claims decoded, never verified), gzip, JSON-in-string, and delimiter-joined
  tuples, with re-classification of the inner parts.
- Derivation search: MD5/SHA-1/SHA-256/SHA-512, HMAC variants, CRC32 and
  XOR-with-repeating-key, over bounded concatenations of the other fields.
  Deterministic and time-bounded; reports a construction only when it
  reproduces the value on every capture.
- Bytecode VM helper: disassemble and emulate a small stack machine.
- Outputs: terminal, JSON, self-contained HTML (strict CSP), and `codegen`
  for a stdlib `urllib` replay script.
- Practice lab: `lab serve` (loopback-only) and `lab capture` with six tiers
  (base64 tuple, XOR+hex, HMAC, nonce-chained, bytecode VM, random control).
- `redact` command and redaction-by-default in reports.
- `bench` command measuring recovery rate, false-derivation rate and replay
  success across randomised lab configurations.
- Exit codes 0/1/2/130.
