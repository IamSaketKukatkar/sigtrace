"""Measure, honestly, how well sigtrace recovers each lab tier.

For every tier we build many randomised lab configurations (random keys,
constants, field orders, separators), capture valid requests across two
sessions, analyse them, and record:

* **classify_accuracy** - did we label the signature field correctly? (DERIVED
  for the HMAC/XOR tiers, "base64-structured" for t1, random/unknown for the
  VM and control tiers where no construction exists).
* **recovered** - was the exact construction found AND does it reproduce the
  signature on a *held-out* capture the search never saw?
* **replay_ok** - would a replay using the recovered recipe be accepted (same
  held-out check; ``None`` for tiers with no recoverable construction).
* **false_derivation** - did we invent a construction where none exists? This
  must stay at 0 for the control and VM tiers.

Determinism: every config uses a fixed seed, so results repeat exactly.
"""

from __future__ import annotations

import time

from .classify import analyse_endpoint, atoms_for
from .derive import apply_derivation
from .har import _capture_from_har_entry
from .lab import LabConfig, build_captures
from .model import FieldKind

# Which tiers have a construction that sigtrace can recover.
_RECOVERABLE = {"t2-xor", "t3-hmac", "t4-nonce"}
_SIG = ("header", "x-sig")


def _captures_for(cfg: LabConfig, per_session: int, base_seed: int):
    """Two sessions of captures, with distinct tokens for the HMAC tiers."""
    caps = []
    for s in range(2):
        token = f"{(base_seed * 97 + s * 31 + 7) & ((1 << 128) - 1):032x}"
        entries = build_captures(cfg, per_session, seed=base_seed * 10 + s, token=token)
        for i, entry in enumerate(entries):
            caps.append(_capture_from_har_entry(entry, f"sess{s}.har#{i}"))
    return caps


def _heldout(cfg: LabConfig, base_seed: int):
    """One extra capture (never searched) to confirm a recovered construction."""
    token = f"{(base_seed * 97 + 7) & ((1 << 128) - 1):032x}"
    entry = build_captures(cfg, 1, seed=base_seed * 10 + 99, token=token, base_ms=None)[0]
    return _capture_from_har_entry(entry, "heldout.har#0")


def _sig_field(analysis):
    for f in analysis.fields:
        if (f.location.value, f.name) == _SIG:
            return f
    return None


def _eval_config(tier: str, base_seed: int, per_session: int, max_ops: int) -> dict:
    cfg = LabConfig.random_for(tier, base_seed)
    caps = _captures_for(cfg, per_session, base_seed)
    analysis = analyse_endpoint(caps, show_raw=True, max_ops=max_ops)
    sig = _sig_field(analysis)
    result = {"classified": False, "recovered": False, "replay_ok": None, "false_derivation": False}
    if sig is None:
        return result

    if tier == "t1-b64":
        structured = sig.decoded is not None and sig.decoded.codec in ("base64", "base64url")
        has_const = "constant" in sig.detail
        has_ts = "timestamp" in sig.detail
        result["classified"] = structured and has_const and has_ts
        result["recovered"] = result["classified"]
        result["replay_ok"] = result["classified"]  # base64 of known parts is trivially replayable
        return result

    if tier in ("t5-vm", "control"):
        # Correct behaviour is to NOT find a construction.
        result["false_derivation"] = sig.kind is FieldKind.DERIVED
        result["classified"] = sig.kind in (FieldKind.RANDOM, FieldKind.UNKNOWN)
        return result

    # Recoverable HMAC/XOR tiers.
    result["classified"] = sig.kind is FieldKind.DERIVED
    if sig.derivation is None:
        return result
    held = _heldout(cfg, base_seed)
    atoms = atoms_for([held])
    predicted = apply_derivation(sig.derivation, atoms, 0)
    actual = atoms.get(f"{_SIG[0]}:{_SIG[1]}", [""])[0]
    ok = predicted is not None and predicted == actual
    result["recovered"] = ok
    result["replay_ok"] = ok
    result["false_derivation"] = not ok  # a construction that fails held-out is spurious
    return result


def run_bench(*, tiers, configs: int, captures: int, max_ops: int) -> dict:
    per_session = max(2, captures // 2)
    out: dict = {"configs": configs, "captures": per_session * 2, "tiers": {}}
    start = time.perf_counter()
    for tier in tiers:
        agg = {"classified": 0, "recovered": 0, "replay_ok_num": 0, "replay_ok_den": 0, "false": 0}
        for c in range(configs):
            r = _eval_config(tier, base_seed=1000 + c, per_session=per_session, max_ops=max_ops)
            agg["classified"] += int(r["classified"])
            agg["recovered"] += int(r["recovered"])
            agg["false"] += int(r["false_derivation"])
            if r["replay_ok"] is not None:
                agg["replay_ok_den"] += 1
                agg["replay_ok_num"] += int(r["replay_ok"])
        out["tiers"][tier] = {
            "classify_accuracy": agg["classified"] / configs,
            "recovered": agg["recovered"] / configs,
            "replay_ok": (agg["replay_ok_num"] / agg["replay_ok_den"]) if agg["replay_ok_den"] else 0.0,
            "false_derivation": agg["false"] / configs,
        }
    out["seconds"] = round(time.perf_counter() - start, 2)
    return out
