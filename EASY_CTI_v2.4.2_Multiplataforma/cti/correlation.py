from __future__ import annotations

import csv
import io
import json
from dataclasses import asdict
from typing import Any, Iterable
from .normalization import IOC, extract_iocs, normalize


def _flatten(value: Any, prefix: str = "") -> Iterable[tuple[str, str]]:
    if isinstance(value, dict):
        for key, item in value.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            yield from _flatten(item, name)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _flatten(item, f"{prefix}[{index}]")
    elif value is not None:
        yield prefix, str(value)


def correlate(indicators: list[str], events: list[dict[str, Any]], max_matches: int = 5000) -> list[dict[str, Any]]:
    canonical: dict[tuple[str, str], IOC] = {}
    for item in indicators[:5000]:
        ioc = normalize(item)
        canonical[(ioc.type, ioc.value)] = ioc
    matches: list[dict[str, Any]] = []
    for event_index, event in enumerate(events[:20000]):
        for field, text in _flatten(event):
            candidates = extract_iocs(text)
            # Exact scalar values may not be captured by the tokenizer (for example an IPv6 literal).
            try:
                candidates.append(normalize(text))
            except ValueError:
                pass
            seen = set()
            for candidate in candidates:
                key = (candidate.type, candidate.value)
                if key in seen or key not in canonical:
                    continue
                seen.add(key)
                matches.append({
                    "event_index": event_index,
                    "field": field,
                    "indicator": asdict(canonical[key]),
                    "source": event.get("source", "unknown"),
                })
                if len(matches) >= max_matches:
                    return matches
    return matches


def parse_events(filename: str, content: bytes, max_bytes: int = 10 * 1024 * 1024) -> list[dict[str, Any]]:
    if len(content) > max_bytes:
        raise ValueError("Arquivo excede o limite configurado")
    text = content.decode("utf-8-sig", errors="strict")
    lower = filename.lower()
    if lower.endswith(".json"):
        data = json.loads(text)
        if isinstance(data, dict):
            data = data.get("events", [data])
        if not isinstance(data, list) or not all(isinstance(x, dict) for x in data):
            raise ValueError("JSON deve conter uma lista de objetos")
        return data
    if lower.endswith(".csv"):
        return [dict(row) for row in csv.DictReader(io.StringIO(text))]
    raise ValueError("Formato aceito: .json ou .csv")
