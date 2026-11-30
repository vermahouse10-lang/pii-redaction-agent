from .audit import AuditLog
from .llm import call_llm
from .redactor import Redactor, restore


class LeakError(RuntimeError):
    """Raised if personal data is still detected after redaction; nothing is sent to the LLM."""


def safe_complete(text, llm=call_llm, redactor=None, audit: AuditLog = None,
                  instruction="Summarise this clinical note in two sentences:"):
    redactor = redactor or Redactor()
    red = redactor.redact(text)
    leaks = redactor.scan(red.text)                 # fail closed: re-scan before sending
    if leaks:
        raise LeakError(f"Personal data still present after redaction: {[k for k, _ in leaks]}")
    prompt = f"{instruction}\n\n{red.text}"
    output = llm(prompt)
    if audit:
        audit.append(red.counts, text)
    return {"prompt_sent": prompt, "llm_output": output,
            "restored_output": restore(output, red.mapping), "counts": red.counts}
