import argparse
import json
import sys

from . import AuditLog, Redactor, safe_complete


def main():
    ap = argparse.ArgumentParser(description="Redact personal data (DPDP-aware) before text reaches an LLM")
    ap.add_argument("--text", help="text to redact")
    ap.add_argument("--file", help="read text from a file instead")
    ap.add_argument("--names", default="", help="comma-separated names to always redact")
    ap.add_argument("--llm", action="store_true", help="run the full redact -> LLM -> restore pipeline")
    ap.add_argument("--audit", default=None, help="append counts and hashes to this audit log file")
    a = ap.parse_args()
    text = open(a.file).read() if a.file else (a.text if a.text is not None else sys.stdin.read())
    red = Redactor([n.strip() for n in a.names.split(",")])
    if a.llm:
        out = safe_complete(text, redactor=red, audit=AuditLog(a.audit) if a.audit else None)
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        r = red.redact(text)
        print(r.text)
        print("\ncounts:", json.dumps(r.counts))


if __name__ == "__main__":
    main()
