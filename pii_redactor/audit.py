"""Tamper-evident redaction log: each entry stores counts and hashes only, never PII,
and is chained to the previous entry (the same idea as the HealthChain ledger)."""
import hashlib
import json
from datetime import datetime, timezone


def _hash(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class AuditLog:
    def __init__(self, path="audit.jsonl"):
        self.path = path

    def _entries(self):
        try:
            with open(self.path) as f:
                return [json.loads(line) for line in f if line.strip()]
        except FileNotFoundError:
            return []

    def append(self, counts, original_text):
        entries = self._entries()
        entry = {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                 "counts": counts,
                 "textSha256": hashlib.sha256(original_text.encode()).hexdigest(),
                 "prevHash": entries[-1]["entryHash"] if entries else "0" * 64}
        entry["entryHash"] = _hash(entry)
        with open(self.path, "a") as f:
            f.write(json.dumps(entry) + "\n")
        return entry

    def verify(self):
        issues, prev = [], "0" * 64
        for i, e in enumerate(self._entries()):
            body = {k: v for k, v in e.items() if k != "entryHash"}
            if e.get("prevHash") != prev:
                issues.append({"entry": i, "problem": "chain link broken"})
            if _hash(body) != e.get("entryHash"):
                issues.append({"entry": i, "problem": "entry modified"})
            prev = e.get("entryHash")
        return issues
