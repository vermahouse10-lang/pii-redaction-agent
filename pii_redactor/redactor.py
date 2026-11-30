import re
from dataclasses import dataclass, field

from .patterns import DETECTORS


@dataclass
class RedactionResult:
    text: str
    mapping: dict = field(default_factory=dict)   # token -> original (keep this LOCAL, never send it)
    counts: dict = field(default_factory=dict)    # type -> number of occurrences redacted


def _normalise(kind: str, value: str) -> str:
    if kind == "PHONE":
        return re.sub(r"\D", "", value)[-10:]
    if kind in ("AADHAAR", "ABHA_ID"):
        return re.sub(r"\D", "", value)
    if kind in ("EMAIL", "ABHA_ADDRESS", "NAME"):
        return re.sub(r"\s+", " ", value.strip().lower())
    return value.strip().upper()


class Redactor:
    """Replaces personal data with stable placeholders such as [EMAIL_1].

    The same value always gets the same token, so an LLM can still reason about
    "the same person" without seeing who it is.
    """

    def __init__(self, known_names=()):
        self.detectors = list(DETECTORS)
        names = [n for n in known_names if n and n.strip()]
        if names:
            pattern = r"\b(?:" + "|".join(re.escape(n) for n in names) + r")\b"
            self.detectors.append(("NAME", re.compile(pattern, re.I), 0, None))

    def _spans(self, text):
        taken = []
        for kind, rx, group, validator in self.detectors:
            for m in rx.finditer(text):
                s, e = m.span(group)
                if s == -1 or any(s < te and e > ts for ts, te, _ in taken):
                    continue
                if validator and not validator(text[s:e]):
                    continue
                taken.append((s, e, kind))
        return sorted(taken)

    def scan(self, text):
        """List (type, value) pairs of personal data still present in `text`."""
        return [(k, text[s:e]) for s, e, k in self._spans(text)]

    def redact(self, text) -> RedactionResult:
        ids, mapping, counts, parts, last = {}, {}, {}, [], 0
        per_type = {}
        for s, e, kind in self._spans(text):
            original = text[s:e]
            key = (kind, _normalise(kind, original))
            if key not in ids:
                per_type[kind] = per_type.get(kind, 0) + 1
                ids[key] = f"[{kind}_{per_type[kind]}]"
                mapping[ids[key]] = original
            counts[kind] = counts.get(kind, 0) + 1
            parts.append(text[last:s])
            parts.append(ids[key])
            last = e
        parts.append(text[last:])
        return RedactionResult("".join(parts), mapping, counts)


def restore(text, mapping):
    """Put the original values back into an LLM response (runs locally)."""
    for token in sorted(mapping, key=len, reverse=True):
        text = text.replace(token, mapping[token])
    return text
