# Case Study No. 159 — Incident Report Summarization and Escalation

Beginner-friendly Python + Streamlit + SQLite + Gemini AI web application for IT incident intake, secret protection, AI summarization & extraction, severity assessment (`SEV 1`–`SEV 4`), human confirmation, security escalation, and team routing.

## Project Files

- `app.py` — Streamlit web UI (Intake & Triage Form, Incident Dashboard, Severity Matrix & Scenarios, Security Checklist).
- `config.py` — Loads `.env` settings and defines `SEV 1`–`SEV 4` matrix and response teams.
- `redactor.py` — Masks passwords, API keys, JWTs, DB credentials, private keys, and sensitive PII before AI calls and in outputs.
- `ai_extractor.py` — Structured prompt + Gemini API extraction of summary, affected service, symptoms, start time, user impact, and security indicators (with a local offline fallback when no API key is configured).
- `severity_rules.py` — Deterministic severity rubric, security escalation flags, and response-team recommendations.
- `database.py` — SQLite persistence preserving original reports and UTC timestamps alongside sanitized summaries and human confirmation records.
- `scenarios.py` — 5 synthetic incident scenarios (`SCEN-1` to `SCEN-5`) across `SEV 1`–`SEV 4`.
- `docs/workflow_and_rubric.md` — Intake/escalation workflow, prompt template, and severity matrix.
- `docs/security_testing_checklist.md` — Security & escalation test checklist.

## Setup & Run

1. Copy `.env.example` to `.env` and add your Gemini API key (optional — you can also enter a session-only key in the Streamlit sidebar, or use Local Fallback Mode offline):
   ```bash
   cp .env.example .env
   ```
2. Run unit & UI tests:
   ```bash
   venv/bin/pytest -v
   ```
3. Launch the Streamlit web app:
   ```bash
   venv/bin/streamlit run app.py
   ```
