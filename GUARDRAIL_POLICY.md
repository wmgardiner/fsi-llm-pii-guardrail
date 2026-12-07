# FSI LLM Guardrail Policy

| Category | Severity | Default Action |
|---|---|---|
| `PCI_PAN` (Luhn-validated) | CRITICAL | `REDACT` |
| `API_SECRET` | CRITICAL | `REDACT` |
| `IBAN` | HIGH | `REDACT` |
| `AU_TFN` | HIGH | `REDACT` |
| `AU_BSB` | MEDIUM | `REDACT` |
| `PROMPT_INJECTION` | CRITICAL | `BLOCK` |
