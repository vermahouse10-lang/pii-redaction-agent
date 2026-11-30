"""Detectors for Indian personal identifiers, plus Verhoeff validation for Aadhaar numbers."""
import re

_D = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],
      [4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],
      [8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]]
_P = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],
      [9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]
_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_valid(number: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_check_digit(payload: str) -> int:
    c = 0
    for i, ch in enumerate(reversed(payload)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return _INV[c]


def _aadhaar_ok(text: str) -> bool:
    digits = re.sub(r"\D", "", text)
    return len(digits) == 12 and verhoeff_valid(digits)


# (type, compiled regex, capture group holding the sensitive part, optional validator)
# Order is priority: earlier detectors win when matches overlap.
DETECTORS = [
    ("EMAIL", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"), 0, None),
    ("ABHA_ADDRESS", re.compile(r"\b[\w.]+@(?:abdm|sbx)\b"), 0, None),
    ("AADHAAR", re.compile(r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)"), 0, _aadhaar_ok),
    ("ABHA_ID", re.compile(r"(?<!\d)\d{2}-\d{4}-\d{4}-\d{4}(?!\d)"), 0, None),
    ("PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), 0, None),
    ("PHONE", re.compile(r"(?<!\d)(?:\+91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d)"), 0, None),
    ("PATIENT_ID", re.compile(r"\b(?:PAT|MRN)[-:\s]?\d{3,}\b"), 0, None),
    ("DOB", re.compile(r"\b(?:DOB|date of birth|born on)\s*[:\-]?\s*(\d{1,2}[/-]\d{1,2}[/-]\d{2,4})", re.I), 1, None),
    # Names are heuristic: titles ("Dr. Sharma") and labels ("Patient Name: Asha Rao") only.
    ("NAME", re.compile(r"\b(?:Dr|Mr|Mrs|Ms|Shri|Smt)\.?\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})"), 1, None),
    ("NAME", re.compile(r"\b(?i:patient name|name|patient)\s*:\s*([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})"), 1, None),
]
