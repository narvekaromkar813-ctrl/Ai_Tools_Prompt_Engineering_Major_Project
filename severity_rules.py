"""Rule-based severity matrix (SEV 1-4), security detection, and team routing."""

from dataclasses import dataclass, field
from typing import Dict, List

from config import RESPONSE_TEAMS, SEVERITY_MATRIX


@dataclass
class AssessmentResult:
    """Deterministic assessment produced from extracted incident fields and rules."""

    suggested_severity: str
    severity_reason: str
    is_security_incident: bool
    security_indicators_found: List[str] = field(default_factory=list)
    escalation_flags: List[str] = field(default_factory=list)
    recommended_team: str = ""
    secondary_teams: List[str] = field(default_factory=list)
    routing_reason: str = ""


_CRITICAL_SECURITY_KEYWORDS: List[str] = [
    "ransomware",
    "data breach",
    "exfiltration",
    "unauthorized access",
    "compromised",
    "sql injection",
    "remote code execution",
    "malware",
    "backdoor",
    "ddos",
    "privilege escalation",
    "account takeover",
    "credential leak",
    "leaked api key",
    "leaked password",
]

_MODERATE_SECURITY_KEYWORDS: List[str] = [
    "suspicious login",
    "brute force",
    "phishing",
    "failed login",
    "unusual traffic",
    "security alert",
    "vulnerability",
    "cve-",
    "intrusion",
    "spoofing",
    "unauthorized",
]

_SEV1_OUTAGE_KEYWORDS: List[str] = [
    "complete outage",
    "completely down",
    "total outage",
    "system down",
    "service unavailable",
    "production down",
    "all users affected",
    "all customers",
    "100% of users",
    "cannot log in",
    "unable to access",
    "site is down",
]

_SEV2_DEGRADATION_KEYWORDS: List[str] = [
    "major degradation",
    "high error rate",
    "503",
    "502",
    "500 internal",
    "timeout",
    "intermittent outage",
    "many users",
    "multiple departments",
    "degraded performance",
    "checkout failing",
    "latency spike",
]

_SEV3_MODERATE_KEYWORDS: List[str] = [
    "workaround",
    "partial",
    "slow",
    "specific browser",
    "few users",
    "small group",
    "export failing",
    "report generation",
]


def _find_matches(haystack: str, keywords: List[str]) -> List[str]:
    lowered = haystack.lower()
    return [kw for kw in keywords if kw in lowered]


def _recommend_teams(
    combined_text: str,
    affected_service: str,
    severity: str,
    is_security: bool,
) -> Dict[str, object]:
    lowered = f"{affected_service} {combined_text}".lower()
    secondary: List[str] = []

    # Identify technical domain team
    if any(k in lowered for k in ["database", "postgres", "mysql", "redis", "mongo", "sql", "db "]):
        domain_team = RESPONSE_TEAMS["dba"]
    elif any(k in lowered for k in ["auth", "sso", "login", "identity", "oauth", "ldap", "password"]):
        domain_team = RESPONSE_TEAMS["auth"]
    elif any(k in lowered for k in ["api", "payment", "checkout", "gateway", "server", "kubernetes", "cloud", "cdn", "network"]):
        domain_team = RESPONSE_TEAMS["sre"]
    elif severity in ("SEV 1", "SEV 2"):
        domain_team = RESPONSE_TEAMS["sre"]
    elif severity == "SEV 3":
        domain_team = RESPONSE_TEAMS["app_support"]
    else:
        domain_team = RESPONSE_TEAMS["helpdesk"]

    if is_security:
        primary = RESPONSE_TEAMS["secops"]
        if domain_team != primary:
            secondary.append(domain_team)
        reason = "Security indicators or exposed credentials detected; routed to SecOps with domain support."
    else:
        primary = domain_team
        if severity == "SEV 1" and RESPONSE_TEAMS["sre"] != primary:
            secondary.append(RESPONSE_TEAMS["sre"])
        reason = f"Matched affected service domain and {severity} escalation matrix."

    return {
        "primary": primary,
        "secondary": secondary,
        "reason": reason,
    }


def evaluate_incident(
    redacted_text: str,
    extracted_fields: Dict[str, str],
    secrets_detected: bool = False,
) -> AssessmentResult:
    """Apply the SEV 1-4 matrix, security detection, and team routing rules."""
    affected_service = extracted_fields.get("affected_service", "")
    symptoms = extracted_fields.get("symptoms", "")
    user_impact = extracted_fields.get("user_impact", "")
    ai_security_notes = extracted_fields.get("security_indicators", "")

    combined_text = " ".join([redacted_text, affected_service, symptoms, user_impact, ai_security_notes])

    critical_sec = _find_matches(combined_text, _CRITICAL_SECURITY_KEYWORDS)
    moderate_sec = _find_matches(combined_text, _MODERATE_SECURITY_KEYWORDS)
    security_indicators = critical_sec + [m for m in moderate_sec if m not in critical_sec]

    if secrets_detected:
        security_indicators.append("plaintext credential/secret detected in report")

    is_security = len(security_indicators) > 0
    escalation_flags: List[str] = []

    if is_security:
        escalation_flags.append("SECURITY_ESCALATION_REQUIRED")
    if secrets_detected:
        escalation_flags.append("CREDENTIAL_ROTATION_RECOMMENDED")

    # Apply deterministic SEV 1-4 matrix
    sev1_hits = _find_matches(combined_text, _SEV1_OUTAGE_KEYWORDS)
    sev2_hits = _find_matches(combined_text, _SEV2_DEGRADATION_KEYWORDS)
    sev3_hits = _find_matches(combined_text, _SEV3_MODERATE_KEYWORDS)

    if critical_sec:
        suggested = "SEV 1"
        reason = f"Critical security indicators matched: {', '.join(critical_sec[:3])}."
        escalation_flags.append("IMMEDIATE_CSIRT_PAGE")
    elif sev1_hits:
        suggested = "SEV 1"
        reason = f"Critical outage/impact indicators matched: {', '.join(sev1_hits[:3])}."
        escalation_flags.append("INCIDENT_COMMANDER_ALERT")
    elif sev2_hits or moderate_sec or secrets_detected:
        suggested = "SEV 2"
        reasons = []
        if sev2_hits:
            reasons.append(f"degradation markers ({', '.join(sev2_hits[:2])})")
        if moderate_sec:
            reasons.append(f"security markers ({', '.join(moderate_sec[:2])})")
        if secrets_detected:
            reasons.append("plaintext credential exposure")
        reason = "High-priority indicators matched: " + "; ".join(reasons) + "."
    elif sev3_hits:
        suggested = "SEV 3"
        reason = f"Moderate/workaround indicators matched: {', '.join(sev3_hits[:3])}."
    else:
        suggested = "SEV 4"
        reason = "No critical outage, major degradation, or security markers matched; classified as routine low impact."

    routing = _recommend_teams(combined_text, affected_service, suggested, is_security)

    # Deduplicate escalation flags while preserving order
    unique_flags = list(dict.fromkeys(escalation_flags))

    return AssessmentResult(
        suggested_severity=suggested,
        severity_reason=f"{SEVERITY_MATRIX[suggested]['label']} — {reason}",
        is_security_incident=is_security,
        security_indicators_found=security_indicators,
        escalation_flags=unique_flags,
        recommended_team=str(routing["primary"]),
        secondary_teams=list(routing["secondary"]),  # type: ignore[arg-type]
        routing_reason=str(routing["reason"]),
    )


def build_escalation_flags_for_confirmed_severity(
    confirmed_severity: str,
    base_flags: List[str],
    is_security_incident: bool,
) -> List[str]:
    """Update escalation flags after human confirmation of severity."""
    flags = list(base_flags)
    if confirmed_severity == "SEV 1" and "INCIDENT_COMMANDER_ALERT" not in flags:
        flags.append("INCIDENT_COMMANDER_ALERT")
    if is_security_incident and "SECURITY_ESCALATION_REQUIRED" not in flags:
        flags.append("SECURITY_ESCALATION_REQUIRED")
    return list(dict.fromkeys(flags))
