# Walkthrough

This document explains every file in sigtrace and the key functions, in plain
English, as preparation for talking about the project in an interview. At the
end there are five likely questions with honest answers.

## The big picture

sigtrace answers one question: **given several recordings of the same API
call, how is each part of the request built?** The pipeline is:

1. **Parse** the recordings into `Capture` objects (`har.py`).
2. **Group** them by endpoint and build one `Observation` per field
   (`classify.py`).
3. **Classify** each field: constant, per-session, timestamp, counter, random,
   or derived (`classify.py`, with help from `encoding.py` and `derive.py`).
4. **Report** the result as text, JSON or HTML (`report.py`, `reports/html.py`)
   and optionally generate a replay script (`codegen.py`).

A built-in **practice lab** (`lab.py`) produces the recordings, so the whole
thing runs offline and in CI. A small **bytecode VM** (`vm.py`) handles signers
that are implemented as tiny virtual machines. `bench.py` measures how well the
tool does across many randomised lab configurations.

## `model.py`: the shared vocabulary

Dataclasses only. `Capture` is one request (method, host, path, headers, query,
cookies, body, and the capture time). `Observation` is one field's values
across every capture. `FieldResult` is the verdict for a field, and `Analysis`
collects the verdicts for one endpoint. `Derivation` holds both a
human-readable recipe (`hex(md5(path + ts))`) and a machine-usable spec so the
code generator can emit working code without parsing the string. `Location` and
`FieldKind` are `StrEnum`s.

## `har.py`: reading recordings

`load_captures(path)` reads a HAR 1.2 file **or** a loose mitmproxy-style JSON
file and returns `(captures, warnings)`. The design choices that matter:

- **Robustness.** A single malformed entry becomes a warning, not a crash, so
  one bad record does not lose the whole file. Only a file that cannot be read
  or is not JSON at all raises `HarError`.
- **Size cap.** Files are checked against `max_bytes` (512 MiB default) before
  reading, so a hostile multi-gigabyte HAR cannot exhaust memory.
- **Bodies.** `postData` may be base64 (decoded), binary (kept as latin-1 and
  tagged), or structured form params (joined). `utf-8-sig` handles a BOM.
- **HTTP/2 pseudo-headers.** `:method`, `:path`, `:authority`, `:scheme` are
  pulled out to fill in the method, path and host when the URL is missing, and
  are then excluded from the normal header list.
- **Duplicates kept.** Headers, query params and cookies are lists of pairs in
  wire order, so duplicate names survive.

## `encoding.py`: peeling encodings

Each `try_*` function decodes exactly one layer and returns a `Decoded` or
`None`. `peel()` applies them in a fixed order (JWT and gzip before base64,
because a JWT's parts *are* base64url) and recurses, building a small tree. The
detection is deliberately conservative: a base64 or hex layer is only reported
when the decoded bytes are ≥90% printable, so a random token is not
mislabelled. `split_delimited()` finds a separator that splits every value into
the same number of parts, which is how a joined tuple like
`random-constant-timestamp` gets taken apart. `shannon_entropy()` and
`describe_alphabet()` back the "random" classification.

## `derive.py`: the search for "derived" fields

This is the core algorithm. `search_derivation(target, atoms, ...)` tries to
reproduce the target values from the other fields. The space is:

- **messages**: ordered concatenations of up to three atoms, with one of six
  separators;
- **transforms**: MD5/SHA-1/SHA-256/SHA-512 (plain and HMAC), CRC32, and
  XOR-with-a-repeating-key;
- **output**: hex (upper/lower), base64, base64url, and truncations to 8/16/32.

Two ideas keep it fast and honest:

- **Pruning.** A changing target can only come from a message that contains at
  least one changing atom, so sequences of only-constant atoms are skipped.
  This is exact, not a heuristic.
- **Lazy verification.** For a digest recipe we hash *capture 0* first and only
  continue to the other captures if an encoding of that one digest matches. Most
  recipes fail here, so this skips ~N× the work.

A construction is returned only if it reproduces the value on **every** capture.
The search is deterministic (fixed enumeration order) and bounded (`max_ops`
recipe attempts). HMAC keys come only from values present in the captures
(per-session values are tried first, since a key delivered in an earlier
response shows up as a per-session field) or from a user wordlist — never
brute-forced. `apply_derivation()` re-runs a found recipe on a new capture,
which is how the bench confirms a construction on held-out data.

## `classify.py`: putting fields in buckets

`analyse_endpoint(captures)` does the work. It builds observations, runs a core
classifier (`_classify_core`) that recognises constant, per-session (constant
within each session, different across sessions — where **each input file is one
session**), timestamp (with measured skew from the capture time), and counter.
Anything still changing is handed to `search_derivation`; if a construction is
found the field becomes *derived*, otherwise it is *random* (if every value is
distinct) or *unknown*. Finally, if a value peels into a delimited tuple, each
component is classified too, which is what turns the base64 blob into
"random, constant, timestamp".

## `redact.py`: not leaking secrets

`looks_secret(name, value)` flags `Authorization`, cookies, anything whose name
matches token/secret/session patterns, JWTs and long high-entropy strings.
`redact_value` masks the middle of a value for display (reports redact by
default). `redact_har` rewrites a whole HAR in place for safe sharing.

## `lab.py`: the practice target

`sign(cfg, ctx)` is the single source of truth for each tier's signature; the
server verifies by recomputing it and the capture driver uses it to produce
valid requests. `build_captures`/`make_har` generate reproducible HAR files
without any sockets. `make_server` builds a `ThreadingHTTPServer` bound to
`127.0.0.1` only. Tiers rise in difficulty from a base64 tuple to an HMAC with a
session key, a nonce-chained scheme, and a bytecode-VM signer, plus a control
whose signature is genuinely random.

## `vm.py`: tiny stack machine

`load_program` validates a JSON opcode table and bytecode. `disassemble`
produces a readable listing. `emulate` runs it with a step limit, a stack-size
limit and a per-value size limit, over a fixed, closed set of opcodes (no
`eval`). This models the small VMs that real obfuscated signers sometimes use.

## `codegen.py`: a replay script

`generate(analysis, template)` writes a standalone `urllib` script. Timestamps
become "now", counters increment, random fields are regenerated, constants are
kept, and each derived field gets a real `sign_*` function built from its
`Derivation` spec. A changing field with no recovered rule becomes a clearly
marked `TODO` stub.

## `report.py` and `reports/html.py`

`report.py` renders terminal text (interesting kinds first) and JSON.
`reports/html.py` renders a self-contained page: everything inline, every value
HTML-escaped, a strict `Content-Security-Policy` that forbids scripts, and
tables wrapped so they do not overflow a 375 px screen.

## `cli.py`: the front door

argparse with subcommands `analyze`, `redact`, `codegen`, `lab serve|capture`,
`vm` and `bench`. Numeric flags are validated (exit 2 on bad values), output
supports `-` for stdout, and file writes are atomic (temp file + `os.replace`).

## `bench.py`: honest measurement

For each tier it builds many randomised configs, captures across two sessions,
analyses them, and records classification accuracy, exact-recovery rate (checked
on a held-out capture), replay success and the false-derivation rate on the
tiers where no construction exists.

## Five likely interview questions

**1. How do you avoid claiming a construction that is not real?**
A recipe is only reported if it reproduces the value on *every* capture, and the
bench re-checks it on a held-out capture the search never saw. On the control
and VM tiers, where no hash construction exists, the measured false-derivation
rate is 0. The XOR solver is the one place where an *equivalent but
non-canonical* construction can be reported; because the recovered key stream
must be identical across all captures, anything it reports still replays
correctly.

**2. Why is the search deterministic and bounded, and not just "try harder"?**
Determinism means a result is reproducible and testable; a flaky search is
useless for CI. The bound (`max_ops` recipe attempts) guarantees it finishes.
The pruning (skip all-constant messages) and lazy verification (hash capture 0
first) mean the real construction is usually reached long before the bound.

**3. What can it not do?**
It cannot recover a signature that depends on a secret not present in the
captures (a hard-coded client key you never see), on device attestation, or on
server-side state. The search space is bounded to the documented set of
constructions, so an exotic one (a custom VM, say) is reported as "not found"
rather than guessed — which is why the VM helper exists.

**4. Why treat each input file as a session?**
Per-session fields (a token issued once per login) are constant within a session
but change across sessions. A browser HAR export is exactly one session, so one
file = one session is the natural, honest mapping, and it lets the tool tell a
session token apart from a true constant without inventing session boundaries.

**5. How is the HTML report kept safe?**
Field names and values come from captured traffic, so they are untrusted. Every
value is HTML-escaped, there are no external or inline scripts, and the CSP
(`default-src 'none'`, no `script-src`) means even an injected `<script>` cannot
run. A test asserts that a `<script>` field name is escaped.
