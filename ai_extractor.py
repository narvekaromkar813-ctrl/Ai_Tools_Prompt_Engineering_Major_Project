"""AI-powered incident summarization and structured field extraction.

Receives ONLY redacted incident text (never raw secrets) and produces:
- summary
- affected_service
- symptoms
- start_time
- user_impact
- security_indicators
"""

import json
import re
from dataclasses import dataclass
from typing import Dict, Optional

from config import GEMINI_API_KEY, GEMINI_MODEL
from redactor import redact_structure, redact_text

SYSTEM_PROMPT = """You are an IT Incident Triage Assistant for an enterprise support team.
Analyze the sanitized incident report and return a valid JSON object with EXACTLY these keys:
- "summary": A concise 2-3 sentence standardized summary for responders. Never include passwords, API keys, tokens, or confidential PII.
- "affected_service": The primary application, database, network, or service affected (or "Not specified").
- "symptoms": Specific error codes, behaviors, or failure symptoms observed (or "Not specified").
- "start_time": When the incident began if stated (or "Not specified").
- "user_impact": Who and how many users/departments are affected and how severely (or "Not specified").
- "security_indicators": Any signs of unauthorized access, malware, phishing, DDoS, data leak, or exposed credentials (or "None").

Respond with raw JSON only."""


@dataclass
class ExtractionOutput:
    """Standardized output returned by either Gemini AI or the local fallback extractor."""

    summary: str
    affected_service: str
    symptoms: str
    start_time: str
    user_impact: str
    security_indicators: str
    ai_mode: str
    warning: Optional[str] = None

    def to_dict(self) -> Dict[str, str]:
        return {
            "summary": self.summary,
            "affected_service": self.affected_service,
            "symptoms": self.symptoms,
            "start_time": self.start_time,
            "user_impact": self.user_impact,
            "security_indicators": self.security_indicators,
        }


def build_user_prompt(redacted_text: str, channel: str) -> str:
    """Create the structured extraction prompt using redacted text only."""
    return (
        f"Intake Channel: {channel}\n"
        "Sanitized Incident Report:\n"
        f'"""\n{redacted_text}\n"""\n\n'
        "Extract the fields and produce the standardized JSON summary."
    )


def _extract_time_hint(text: str) -> str:
    patterns = [
        r"\b\d{1,2}:\d{2}\s*(?:UTC|IST|GMT|EST|PST|AM|PM)?\b",
        r"\b\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}(?::\d{2})?(?:Z|UTC)?\b",
        r"(?i)\b(?:since|started at|around|at)\s+([A-Za-z0-9: ,/-]{3,25})",
    ]
    for pattern in patterns:
        match = re.search(pattern, text)
        if match:
            return match.group(0).strip()
    return "Not specified"


def _local_fallback_extract(redacted_text: str, channel: str, warning: Optional[str] = None) -> ExtractionOutput:
    """Deterministic local extractor used when no API key is set or when offline."""
    lowered = redacted_text.lower()

    # Guess affected service
    service_map = [
        ("Checkout / Payment API", ["checkout", "payment", "stripe", "billing"]),
        ("Authentication / SSO Service", ["sso", "login", "auth", "oauth", "ldap"]),
        ("Production Database", ["postgres", "mysql", "database", "db ", "sql", "redis"]),
        ("Finance File Server", ["file server", "shared drive", "finance server", "smb"]),
        ("Reporting Dashboard", ["report", "csv", "export", "analytics", "dashboard"]),
        ("Student / Web Portal", ["portal", "website", "ui", "frontend", "footer"]),
    ]
    affected_service = "General IT Service"
    for label, keywords in service_map:
        if any(kw in lowered for kw in keywords):
            affected_service = label
            break

    # Guess symptoms
    symptom_phrases = []
    for kw in [
        "503", "502", "500", "401", "timeout", "completely down", "outage",
        "encrypted", "ransom", "slow", "failing", "error", "typo", "crash",
    ]:
        if kw in lowered:
            symptom_phrases.append(kw)
    symptoms = ", ".join(symptom_phrases) if symptom_phrases else "Reported service disruption (see sanitized description)"

    start_time = _extract_time_hint(redacted_text)

    # Guess user impact
    if any(w in lowered for w in ["all users", "all customers", "100%", "entire"]):
        user_impact = "Widespread / all users unable to use the service."
    elif any(w in lowered for w in ["many users", "multiple", "40%", "department"]):
        user_impact = "Multiple users or departments experiencing disruption."
    elif any(w in lowered for w in ["few users", "small group", "safari"]):
        user_impact = "Limited group of users impacted; workaround may exist."
    else:
        user_impact = "Single user or minor operational impact."

    # Security indicators
    sec_hits = [
        kw for kw in [
            "ransomware", "unauthorized", "breach", "phishing", "sql injection",
            "ddos", "malware", "credential", "[REDACTED_",
        ]
        if kw.lower() in lowered
    ]
    security_indicators = ", ".join(sec_hits) if sec_hits else "None"

    clean_preview = redacted_text.strip().replace("\n", " ")
    if len(clean_preview) > 180:
        clean_preview = clean_preview[:177] + "..."

    summary = (
        f"[{channel}] Incident affecting {affected_service}. "
        f"Observed symptoms: {symptoms}. Impact: {user_impact}"
    )

    cleaned = redact_structure(
        {
            "summary": summary,
            "affected_service": affected_service,
            "symptoms": symptoms,
            "start_time": start_time,
            "user_impact": user_impact,
            "security_indicators": security_indicators,
        }
    )

    return ExtractionOutput(
        summary=cleaned["summary"],
        affected_service=cleaned["affected_service"],
        symptoms=cleaned["symptoms"],
        start_time=cleaned["start_time"],
        user_impact=cleaned["user_impact"],
        security_indicators=cleaned["security_indicators"],
        ai_mode="Local Fallback (No API Key)" if warning is None else "Local Fallback (API Error)",
        warning=warning,
    )


def _parse_json_response(raw_text: str) -> Dict[str, str]:
    """Parse JSON safely even if wrapped in markdown code fences."""
    text = raw_text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("AI response JSON must be an object.")
    return {
        "summary": str(data.get("summary", "Not specified")).strip(),
        "affected_service": str(data.get("affected_service", "Not specified")).strip(),
        "symptoms": str(data.get("symptoms", "Not specified")).strip(),
        "start_time": str(data.get("start_time", "Not specified")).strip(),
        "user_impact": str(data.get("user_impact", "Not specified")).strip(),
        "security_indicators": str(data.get("security_indicators", "None")).strip(),
    }


def extract_incident_details(
    redacted_text: str,
    channel: str,
    api_key: Optional[str] = None,
    use_fallback_only: bool = False,
) -> ExtractionOutput:
    """Summarize and extract structured fields from already-redacted incident text."""
    # Always re-sanitize input as a strict safety barrier before any external API call
    safe_text = redact_text(redacted_text).redacted_text
    effective_key = (api_key if api_key is not None else GEMINI_API_KEY).strip()

    if use_fallback_only or not effective_key or effective_key == "your_gemini_api_key_here":
        return _local_fallback_extract(safe_text, channel)

    try:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=effective_key)
        response = client.models.generate_content(
            model=GEMINI_MODEL,
            contents=build_user_prompt(safe_text, channel),
            config=types.GenerateContentConfig(
                system_instruction=SYSTEM_PROMPT,
                response_mime_type="application/json",
                temperature=0.2,
            ),
        )
        parsed = _parse_json_response(response.text or "{}")
        # Defense-in-depth: mask anything sensitive in AI output as well
        cleaned = redact_structure(parsed)

        return ExtractionOutput(
            summary=cleaned["summary"],
            affected_service=cleaned["affected_service"],
            symptoms=cleaned["symptoms"],
            start_time=cleaned["start_time"],
            user_impact=cleaned["user_impact"],
            security_indicators=cleaned["security_indicators"],
            ai_mode=f"Gemini AI ({GEMINI_MODEL})",
        )
    except Exception as exc:
        # Never expose the API key in error messages
        safe_err = str(exc)
        if effective_key:
            safe_err = safe_err.replace(effective_key, "[REDACTED_API_KEY]")
        return _local_fallback_extract(
            safe_text,
            channel,
            warning=f"Gemini API unavailable ({type(exc).__name__}: {safe_err[:140]}). Used local fallback.",
        )
