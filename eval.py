"""Measure detection on synthetic clinical notes with known ground truth.

Run: python eval.py        (all data is synthetic; numbers are measured at run time)

Two note styles are used on purpose:
  * structured notes with labels/titles, where the name heuristics apply
  * free-text notes where a name appears with NO cue, which the regex approach cannot find
Distractors (BP, order numbers, an Aadhaar-shaped number with a bad checksum) must NOT be redacted.
"""
import json
import random

from pii_redactor import Redactor
from pii_redactor.patterns import verhoeff_check_digit

FIRST = ["Asha", "Rohan", "Meera", "Kabir", "Divya", "Neel", "Sana", "Arjun", "Tara", "Vikas", "Isha", "Aman"]
LAST = ["Rao", "Iyer", "Nair", "Shah", "Menon", "Joshi", "Khan", "Das", "Gill", "Rane", "Bose", "Patil"]
DOCS = ["Sharma", "Kulkarni", "Verma", "Reddy", "Mehta", "Banerjee"]


def digits(r, n):
    return "".join(str(r.randrange(10)) for _ in range(n))


def aadhaar(r, valid=True):
    payload = str(r.randrange(2, 10)) + digits(r, 10)
    check = verhoeff_check_digit(payload)
    if not valid:
        check = (check + 1) % 10
    num = payload + str(check)
    return f"{num[:4]} {num[4:8]} {num[8:]}" if r.random() < 0.5 else num


def phone(r):
    n = str(r.randrange(6, 10)) + digits(r, 9)
    return r.choice([n, f"+91 {n[:5]} {n[5:]}", f"{n[:5]}-{n[5:]}"])


def make_structured(r):
    first, last, doc = r.choice(FIRST), r.choice(LAST), r.choice(DOCS)
    truth = {
        "NAME": [f"{first} {last}", doc],
        "DOB": [f"{r.randrange(1, 29):02d}/{r.randrange(1, 13):02d}/{r.randrange(1950, 2015)}"],
        "PHONE": [phone(r)], "EMAIL": [f"{first.lower()}.{last.lower()}{r.randrange(100)}@example.com"],
        "AADHAAR": [aadhaar(r)],
        "PAN": ["".join(r.choice("ABCDEFGHJKLMNPQRSTUVWXYZ") for _ in range(5)) + digits(r, 4) + "K"],
        "ABHA_ID": [f"{digits(r, 2)}-{digits(r, 4)}-{digits(r, 4)}-{digits(r, 4)}"],
        "PATIENT_ID": [f"PAT-{r.randrange(1, 9999):04d}"],
    }
    distract = [f"order no 1{digits(r, 9)}", f"BP {r.randrange(100, 140)}/{r.randrange(60, 90)}",
                f"accession {aadhaar(r, valid=False).replace(' ', '')}"]
    note = (f"Patient Name: {truth['NAME'][0]}\nDOB: {truth['DOB'][0]}\nPhone: {truth['PHONE'][0]}\n"
            f"Email: {truth['EMAIL'][0]}\nAadhaar: {truth['AADHAAR'][0]}\nPAN: {truth['PAN'][0]}\n"
            f"ABHA: {truth['ABHA_ID'][0]}\nPatient ID: {truth['PATIENT_ID'][0]}\n"
            f"Seen by Dr. {doc}. {distract[1]}, {distract[0]}, {distract[2]}. Fever for 3 days.")
    return note, truth, distract


def make_freetext(r):
    first, last = r.choice(FIRST), r.choice(LAST)
    ph = phone(r)
    order = f"order no 1{digits(r, 9)}"
    note = f"{first} {last} came in yesterday, fever not settling. Call {ph} if worse. Ref {order}."
    return note, {"NAME": [f"{first} {last}"], "PHONE": [ph]}, [order]


def evaluate(n_struct=300, n_free=200, seed=11):
    r = random.Random(seed)
    red = Redactor()
    totals = {}
    distract_total = distract_lost = 0

    def check(kind, group, truth, out):
        t = totals.setdefault((group, kind), [0, 0])
        for v in truth:
            t[0] += 1
            t[1] += v not in out        # recall: the value no longer appears in the output

    for make, group, n in ((make_structured, "structured", n_struct), (make_freetext, "free-text", n_free)):
        for _ in range(n):
            note, truth, distract = make(r)
            out = red.redact(note).text
            for kind, vals in truth.items():
                check(kind, group, vals, out)
            for d in distract:
                distract_total += 1
                distract_lost += d not in out        # a distractor that vanished = false positive
    result = {"notes": {"structured": n_struct, "free-text": n_free}, "recall": {}}
    for (group, kind), (total, found) in sorted(totals.items()):
        result["recall"][f"{group}:{kind}"] = f"{found}/{total} ({found / total:.1%})"
    result["false_positives_on_distractors"] = f"{distract_lost}/{distract_total}"
    return result


if __name__ == "__main__":
    res = evaluate()
    for k, v in res["recall"].items():
        print(f"{k:28s} {v}")
    print(f"{'false positives (distractors)':28s} {res['false_positives_on_distractors']}")
    with open("eval_results.json", "w") as f:
        json.dump(res, f, indent=2)
