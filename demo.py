from pii_redactor import Redactor, safe_complete

NOTE = """Patient Name: Asha Rao
DOB: 14/03/1991
Phone: +91 98765 43210, email asha.rao@example.com
Aadhaar: 2345 6789 0124  PAN: ABCDE1234F
ABHA: 91-1234-5678-9012  Patient ID: PAT-001
Seen by Dr. Sharma. BP 120/80, order no 1234567890. Fever for 3 days."""

r = Redactor()
res = r.redact(NOTE)
print("--- REDACTED ---\n" + res.text)
print("\ncounts:", res.counts)
out = safe_complete(NOTE)
print("\n--- SENT TO LLM ---\n" + out["prompt_sent"])
print("\n--- RESTORED LOCALLY ---\n" + out["restored_output"])
