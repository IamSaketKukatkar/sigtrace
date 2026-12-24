"""Shared test helpers and fixtures."""

from __future__ import annotations

import json

import pytest

from sigtrace.lab import LabConfig, make_har


@pytest.fixture
def lab_har(tmp_path):
    """Return a factory that writes a lab HAR for a tier and returns its path."""

    def _make(tier: str, n: int = 8, seed: int = 1) -> str:
        cfg = LabConfig.random_for(tier, seed)
        har = make_har(cfg, n, seed=seed)
        path = tmp_path / f"{tier}.har"
        path.write_text(json.dumps(har), encoding="utf-8")
        return str(path)

    return _make


def minimal_har(entries: list[dict]) -> dict:
    return {"log": {"version": "1.2", "creator": {"name": "t", "version": "1"}, "entries": entries}}


def entry(
    url: str,
    headers: list[dict],
    *,
    method: str = "GET",
    started: str = "2026-12-24T12:00:00Z",
    post: dict | None = None,
) -> dict:
    req = {"method": method, "url": url, "headers": headers, "queryString": [], "cookies": []}
    if post is not None:
        req["postData"] = post
    return {"startedDateTime": started, "request": req, "response": {"status": 200}}
