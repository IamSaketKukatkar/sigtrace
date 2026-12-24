# sigtrace

**Give it a few recordings of the same API call and it tells you which parts
of the request stay the same, which change, and *how* the changing ones are
built.**

![CI](https://github.com/IamSaketKukatkar/sigtrace/actions/workflows/ci.yml/badge.svg)

sigtrace reads captures of the same request (HAR files exported from your
browser's DevTools, or mitmproxy-style JSON), lines them up, and classifies
every header, query parameter, cookie and body field as **constant**,
**per-session**, **timestamp**, **counter**, **random**, or **derived**. For a
derived field it searches a bounded, documented space of constructions
(hashes, HMAC, CRC32, XOR) and reports the one that reproduces the value on
*every* capture — or says honestly that it found none. It can peel encoding
layers (base64, hex, URL-encoding, JWT, gzip, JSON-in-string, joined tuples),
write a terminal / JSON / HTML report, and generate a Python replay script.

Everything is demonstrated against a **practice lab that ships inside the
project**, so it all runs offline and in CI. It has **no runtime
dependencies**: about 2,900 lines of standard-library Python.

> **Scope:** this is for APIs you own or are authorised to test — your own
> integration work, security assessments you have permission for, and CTFs. It
> never makes a network request to anything except loopback. See
> [Ethics and scope](#ethics-and-scope).

## Why this exists

When you integrate with an API — your own, a partner's you are authorised to
call, or a CTF target — one request header or body field often changes on
every call and has to be computed, not copied. Working out how, by hand, is
slow and error-prone: you stare at a column of captured values, guess whether
it is a timestamp or a nonce or a hash of something, and test theories one at a
time.

This project automates the manual method I used in an older learning project:

1. **Watch the traffic** and find the request you care about.
2. **Line up several captures** and spot the one value that changes every time.
3. **Figure out how that value is built** from the other fields and constants.
4. **Re-implement it** so the request can be rebuilt outside the browser.

sigtrace does steps 2-4 for you: it lines the captures up, classifies every
field, and for the changing ones searches for the construction and writes the
code.

### What it builds on (each line says only what the page says)

* **mitmproxy** (https://docs.mitmproxy.org/stable/): its docs describe it as
  "a set of tools that provide an interactive, SSL/TLS-capable intercepting
  proxy for HTTP/1, HTTP/2, and WebSockets," and `mitmdump` as "the
  command-line companion to mitmproxy" ("Think tcpdump for HTTP."). sigtrace
  does not intercept traffic; it reads the flows a tool like this saves.
* **Burp Suite** (https://portswigger.net/burp): PortSwigger's page says
  "PortSwigger makes Burp Suite, used by security professionals worldwide to
  secure the web," and describes Burp Suite Professional as "The world's number
  one web penetration testing toolkit" with a "Full toolkit for manual
  testing." sigtrace is much smaller and narrower: it does one analysis step
  (how a request field is computed) on captures you already have.

In short, mitmproxy and Burp *capture and manipulate* traffic; sigtrace
*analyses captures* to recover how a field is built. It is complementary, not a
replacement.

## Install

```bash
git clone https://github.com/IamSaketKukatkar/sigtrace
cd sigtrace
pip install -e .
sigtrace --version
```

Python 3.11+ required. No other dependencies.

## Quick start

```bash
# 1. Make some captures with the built-in practice lab (writes a HAR).
sigtrace lab capture --tier t1-b64 --count 8 --out demo.har

# 2. Analyse them.
sigtrace analyze demo.har

# 3. Other outputs.
sigtrace analyze demo.har --json report.json --html report.html
sigtrace codegen demo.har --base-url https://your-authorised-target.example --out replay.py

# Strip secrets from a HAR before sharing it.
sigtrace redact recording.har --out safe.har

# Run the lab as a live loopback server and point your own tools at it.
sigtrace lab serve --tier t3-hmac
```

Analyse your own captures the same way — `sigtrace analyze a.har b.har c.har`
treats **each file as one session**, which is how it tells a once-per-login
token apart from a true constant.

## A worked example (real output)

All runs below are from **24 December 2026**, on a MacBook (Apple M5,
macOS 26.6), Python 3.12.16. They are reproducible offline:
`bash scripts/run_examples.sh` regenerates everything in
[`examples/`](examples/).

### Tier 1: base64 of random + constant + timestamp

This is the classic case: a header whose value is base64 of three joined
pieces. Eight captures, analysed:

```
$ sigtrace analyze examples/inputs/t1-b64.har
sigtrace 0.1.0: 1 endpoint(s), 6 field(s), 0 derived construction(s) recovered

POST lab.local/api/v1/search  (8 captures)

  [timestamp  ] header:x-ts  ms since epoch, mean skew +0.0s from capture time (spread 0.0s)
               e.g. 1798113600000
  [counter    ] body:page  increments by 1
               e.g. 1
  [random     ] header:x-sig  base64, length 52, ~239 bits entropy; base64 -> split by '-' into 3: part1=random, part2=constant, part3=timestamp (ms since epoch, ...)
               e.g. MjY5...<redacted 52 chars>
               decoded: base64 (39 bytes) -> 269e0d37f2a74de4-LEWCTMBS-1798113600000
  [constant   ] body:q
  [constant   ] header:content-type
  [constant   ] header:user-agent
```

sigtrace decoded the base64, split the result on `-`, and found the three
pieces: a random 16-hex token, a constant (`LEWCTMBS`), and a millisecond
timestamp that matches the capture time. That is the whole scheme.

### Tier 3: HMAC-SHA256 with a session key

Here the signature is an HMAC keyed by a token the server issues once per
session (it appears in the request as `x-token`):

```
$ sigtrace analyze examples/inputs/t3-hmac.har
...
  [derived    ] header:x-sig  hex(hmac-sha256[key=header:x-token](method '-' path '-' header:x-ts))
               e.g. f3d4...<redacted 64 chars>
  [timestamp  ] header:x-ts  ms since epoch, mean skew +0.0s from capture time ...
  [constant   ] header:x-token
```

sigtrace recovered the exact construction — HMAC-SHA256 over
`method-path-timestamp`, keyed by the session token — confirmed on all 8
captures. `sigtrace codegen` turns that into a ready-to-run `sign()`:

```python
def sign_x_sig(fields):
    """hex(hmac-sha256[key=header:x-token](method '-' path '-' header:x-ts))  (confirmed on 8/8 captures)"""
    msg = '-'.join([METHOD, PATH, fields['header:x-ts']]).encode()
    raw = hmac.new(fields['header:x-token'].encode(), msg, 'sha256').digest()
    return raw.hex()
```

## Headline results

### Correctness: recovery rate across randomised lab configurations

`sigtrace bench` builds many random lab configurations (random keys, constants,
field orders, separators), captures valid requests across two sessions,
analyses them, and checks the recovered construction on a **held-out** capture
the search never saw. This run: **20 configurations per tier, 8 captures each,
172.2 s total**, same machine and date as above
(`sigtrace bench --configs 20 --captures 8`):

| tier | what the signature is | classify | exact recovery | replay accepted | false construction |
|------|------------------------|---------:|---------------:|----------------:|-------------------:|
| t1-b64 | base64 of random+constant+timestamp | 90% | 90% | 90% | 0% |
| t2-xor | hex(message XOR fixed key) | 100% | 100% | 100% | 0% |
| t3-hmac | HMAC-SHA256 with session key | 100% | 100% | 100% | 0% |
| t4-nonce | HMAC keyed by a chained nonce | 100% | 100% | 100% | 0% |
| t5-vm | tiny bytecode-VM signer | 100% | 0% | — | 0% |
| control | genuinely random | 100% | 0% | — | 0% |

How to read this honestly:

* For the four schemes built from hashes/XOR, sigtrace recovers the exact
  construction and the recovered recipe reproduces the signature on a fresh
  capture every time.
* **t1 is 90%, not 100%.** The one miss is when the random lab config uses an
  *empty* separator: the three pieces are concatenated with nothing between
  them, so there is no delimiter to split on and the component breakdown fails.
  sigtrace still identifies the base64 layer; it just cannot cleanly name the
  three parts. This is a real limitation, reported rather than hidden.
* **t5-vm recovery is 0%, and that is correct.** A bytecode-VM signer is not in
  the search space, so sigtrace reports "no construction found" instead of
  inventing one. Use `sigtrace vm` on the extracted bytecode for these.
* **The control tier's false-construction rate is 0%.** When the changing field
  is truly random, sigtrace says so and does not fabricate a recipe. This is
  the number I care about most: a tool that invents constructions is worse than
  useless.

### Robustness and speed: real public HAR files

I ran the parser and classifier over the HAR test fixtures of
[haralyzer](https://github.com/haralyzer/haralyzer) (MIT licence), a real
open-source HAR library — browser exports from Chrome and Firefox, including
deliberately malformed and edge-case files:

```
$ python scripts/measure_parser.py <haralyzer>/tests/data
files=14 parsed_ok=14 failed=0 requests=564 warnings=0
bytes=15630943 (15.63 MB) time=282.5ms throughput=55.3 MB/s
```

**14 of 14 files parsed, 564 requests, 0 failures, 55.3 MB/s.** (I did not
analyse or publish anything about how any real site signs its requests — only
that these files parse.) Analysing lab captures on the same machine runs at
about 11 ms per capture for the base64 tier and 14 ms for HMAC; the
nonce-chained tier is slower (~120 ms per capture) because its derivation
search explores the largest space.

## How it works

1. **Parse** (`har.py`). Read HAR 1.2 or mitmproxy JSON into `Capture` objects.
   Forgiving: a bad entry is skipped with a warning, bodies may be
   base64/binary, duplicate headers survive, HTTP/2 pseudo-headers fill in the
   method/host/path, and files are size-capped.
2. **Line up** (`classify.py`). Group captures by `method + host + path` and
   build one list of values per field.
3. **Classify** (`classify.py`). Decide constant / per-session / timestamp
   (with measured skew) / counter / random for each field.
4. **Peel** (`encoding.py`). Decode base64, hex, URL-encoding, JWT, gzip,
   JSON-in-string and joined tuples, conservatively, and re-classify the inner
   parts.
5. **Derive** (`derive.py`). For anything still changing, search ordered
   concatenations of the other fields through MD5/SHA-1/SHA-256/SHA-512, HMAC,
   CRC32 and XOR, in several encodings and truncations. Report a construction
   only if it reproduces the value on **every** capture. The search is
   deterministic and bounded; it prunes messages made only of constants and
   verifies capture 0 before the rest, so it is fast.
6. **Report / generate** (`report.py`, `reports/html.py`, `codegen.py`).

## Design decisions and trade-offs

* **Each input file is one session.** A browser HAR export is one session, so
  this mapping is natural and lets the tool tell a session token apart from a
  true constant without inventing session boundaries.
* **Report only fully-confirmed constructions.** A recipe that matches 7 of 8
  captures is not reported as found. Partial matches mislead.
* **Bounded, deterministic search.** `--max-ops` caps the number of recipes
  tried; the enumeration order is fixed. A flaky or unbounded search would be
  useless in CI, and "try forever" is not an answer.
* **Redact by default.** Reports mask secrets unless you pass `--raw`, and
  `sigtrace redact` sanitises a HAR for sharing.
* **No runtime dependencies.** Keeps the project easy to read and audit, and
  makes "how does it compute this?" answerable from the standard library.

## Ethics and scope

sigtrace is for **applications you own or are authorised to test**: your own
API-integration debugging, security assessments you have written permission
for, and CTFs. Some honest ground rules:

* Calling the undocumented internal endpoints of a service you do not own is
  usually against its terms of service. For third-party services, use the
  **official, documented API**.
* sigtrace never sends traffic anywhere except loopback. The practice lab binds
  to `127.0.0.1` only, and the generated replay script is left pointed at a
  placeholder URL for *you* to set to a target you are allowed to use.
* The project ships no code aimed at any specific third-party site's anti-abuse
  system. Every demonstration runs against the lab inside this repo.

## Limitations

* It **cannot** recover a signature that depends on a secret not present in the
  captures (a key hard-coded in client code you never capture), on device
  attestation, or on server-side state.
* The search space is **bounded** to the documented set of constructions. An
  exotic scheme — a custom bytecode VM, a cipher sigtrace does not implement —
  is reported as "not found", not guessed. That is deliberate (see the control
  tier result), but it means "not found" does not prove "unbuildable".
* It needs **several captures of the same endpoint** to work; one capture only
  shows values, not which ones change.
* The XOR solver can report an *equivalent but non-canonical* construction
  (there can be more than one key/plaintext pair that fits). Because the key
  stream must be identical across all captures, whatever it reports still
  replays correctly.
* JWTs are decoded, never signature-verified (that needs the key).

## Exit codes

| code | meaning |
|------|---------|
| 0 | success |
| 1 | a gate failed (`analyze --fail-on-unknown` found an unexplained changing field) |
| 2 | usage error (bad flag, missing/unreadable file, not a HAR) |
| 130 | interrupted (Ctrl-C) |

## Project layout

```
sigtrace/
  har.py         HAR 1.2 + mitmproxy JSON parser
  model.py       dataclasses: Capture, Observation, FieldResult, Derivation, Analysis
  classify.py    field classification across captures
  encoding.py    layered encoding detection and peeling
  derive.py      bounded, deterministic derivation search (+ apply_derivation)
  vm.py          tiny stack-machine disassembler and emulator
  redact.py      secret detection and HAR redaction
  lab.py         loopback practice lab: signer, server, capture driver
  codegen.py     Python replay-script generator
  report.py      terminal + JSON renderers
  reports/html.py  self-contained HTML report (strict CSP)
  bench.py       recovery-rate measurement harness
  cli.py         argparse CLI
docs/WALKTHROUGH.md   every file explained, plus interview Q&A
examples/             reproducible captures and outputs
scripts/              run_examples.sh, measure_parser.py
tests/                82 tests
```

## Running tests

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/ruff check . && .venv/bin/ruff format --check .
.venv/bin/pytest -q          # 82 tests
```

Tests never touch the external network; the only sockets used are loopback to
the project's own lab server. Security gates (`pip-audit`, `bandit -r sigtrace
-ll`) run clean in CI.

## License

MIT, see [LICENSE](LICENSE).
