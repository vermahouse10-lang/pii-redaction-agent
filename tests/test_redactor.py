import os
import tempfile
import unittest

from pii_redactor import AuditLog, LeakError, Redactor, restore, safe_complete
from pii_redactor.patterns import verhoeff_check_digit, verhoeff_valid


def make_aadhaar(prefix="23456789012"):
    return prefix + str(verhoeff_check_digit(prefix))


class VerhoeffTests(unittest.TestCase):
    def test_generated_number_is_valid_and_altered_one_is_not(self):
        good = make_aadhaar()
        self.assertTrue(verhoeff_valid(good))
        bad = good[:-1] + str((int(good[-1]) + 1) % 10)
        self.assertFalse(verhoeff_valid(bad))


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.r = Redactor()

    def red(self, text):
        return self.r.redact(text).text

    def test_email_phone_pan(self):
        out = self.red("Mail a.b@x.co.in, call +91 98765 43210 or 9876543210, PAN ABCDE1234F")
        for leaked in ("a.b@x.co.in", "98765 43210", "9876543210", "ABCDE1234F"):
            self.assertNotIn(leaked, out)

    def test_valid_aadhaar_redacted_invalid_kept(self):
        good = make_aadhaar()
        bad = good[:-1] + str((int(good[-1]) + 1) % 10)
        self.assertNotIn(good, self.red(f"id {good}"))
        self.assertIn(bad, self.red(f"lab accession {bad}"))

    def test_spaced_aadhaar(self):
        good = make_aadhaar()
        spaced = f"{good[:4]} {good[4:8]} {good[8:]}"
        self.assertNotIn(spaced, self.red(f"Aadhaar {spaced}"))

    def test_abha_patient_id_dob(self):
        out = self.red("ABHA 91-1234-5678-9012, PAT-001, DOB: 14/03/1991")
        for leaked in ("91-1234-5678-9012", "PAT-001", "14/03/1991"):
            self.assertNotIn(leaked, out)

    def test_names_by_title_and_label(self):
        out = self.red("Patient Name: Asha Rao seen by Dr. Sharma")
        self.assertNotIn("Asha", out)
        self.assertNotIn("Sharma", out)

    def test_known_names_catch_uncued_names(self):
        text = "Kabir came in yesterday."
        self.assertIn("Kabir", Redactor().redact(text).text)           # heuristic misses it
        self.assertNotIn("Kabir", Redactor(known_names=["Kabir"]).redact(text).text)

    def test_clinical_numbers_untouched(self):
        text = "BP 120/80, pulse 88, order no 1234567890, temp 101.2"
        self.assertEqual(self.r.redact(text).text, text)


class ConsistencyTests(unittest.TestCase):
    def test_same_value_same_token_different_value_different_token(self):
        r = Redactor().redact("a@x.com wrote to b@x.com and a@x.com again")
        self.assertEqual(r.text, "[EMAIL_1] wrote to [EMAIL_2] and [EMAIL_1] again")

    def test_phone_formats_share_a_token(self):
        r = Redactor().redact("9876543210 and +91 98765 43210")
        self.assertEqual(r.text, "[PHONE_1] and [PHONE_1]")

    def test_restore_roundtrip(self):
        text = "Mail a@x.com or call 9876543210. Patient Name: Asha Rao."
        r = Redactor().redact(text)
        self.assertEqual(restore(r.text, r.mapping), text)


class PipelineTests(unittest.TestCase):
    def test_llm_never_sees_personal_data(self):
        seen = []
        def fake_llm(prompt):
            seen.append(prompt)
            return "Follow up with [PHONE_1]"
        text = "Patient Name: Asha Rao, phone 9876543210, email asha@x.com"
        out = safe_complete(text, llm=fake_llm)
        for leaked in ("Asha", "9876543210", "asha@x.com"):
            self.assertNotIn(leaked, seen[0])
        self.assertIn("9876543210", out["restored_output"])

    def test_pipeline_fails_closed_on_leak(self):
        class Leaky(Redactor):
            def redact(self, text):
                from pii_redactor import RedactionResult
                return RedactionResult(text, {}, {})        # simulates a broken redactor
        with self.assertRaises(LeakError):
            safe_complete("call 9876543210", llm=lambda p: "x", redactor=Leaky())


class AuditTests(unittest.TestCase):
    def test_chain_verifies_and_detects_edit(self):
        with tempfile.TemporaryDirectory() as d:
            log = AuditLog(os.path.join(d, "audit.jsonl"))
            log.append({"EMAIL": 1}, "text one")
            log.append({"PHONE": 2}, "text two")
            self.assertEqual(log.verify(), [])
            with open(log.path) as f:
                content = f.read().replace('"EMAIL": 1', '"EMAIL": 0')
            with open(log.path, "w") as f:
                f.write(content)
            self.assertTrue(log.verify())

    def test_log_holds_no_personal_data(self):
        with tempfile.TemporaryDirectory() as d:
            log = AuditLog(os.path.join(d, "audit.jsonl"))
            safe_complete("Mail asha@x.com", llm=lambda p: "ok", audit=log)
            with open(log.path) as f:
                self.assertNotIn("asha@x.com", f.read())


if __name__ == "__main__":
    unittest.main()
