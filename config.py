"""Application configuration, severity matrix, and response-team definitions."""

import os
from pathlib import Path
from typing import Dict, List
from dotenv import load_dotenv

# Load environment variables from .env if present
BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

# AI API settings (never hardcoded; always read from environment)
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"

# SQLite database location
DB_PATH = str(BASE_DIR / "incidents.db")

# Supported intake channels from Case Study 159
INTAKE_CHANNELS: List[str] = ["Web Form", "Email", "Ticketing Tool"]

# Predefined Severity Matrix (SEV 1 to SEV 4)
SEVERITY_MATRIX: Dict[str, Dict[str, str]] = {
    "SEV 1": {
        "label": "SEV 1 - Critical",
        "sla": "Immediate (<= 15 mins)",
        "criteria": (
            "Complete outage of a critical production service, widespread user impact, "
            "or active security breach / credential leak / ransomware."
        ),
        "escalation_target": "Incident Commander + On-Call SRE / SecOps (CSIRT)",
    },
    "SEV 2": {
        "label": "SEV 2 - High",
        "sla": "Urgent (<= 30 mins)",
        "criteria": (
            "Major degradation of core functionality, high error rates affecting many users, "
            "or suspicious security anomaly requiring urgent triage."
        ),
        "escalation_target": "Senior Service Owner + On-Call Engineer (or SecOps)",
    },
    "SEV 3": {
        "label": "SEV 3 - Medium",
        "sla": "Standard (<= 4 hours)",
        "criteria": (
            "Partial or non-critical issue affecting a limited group of users with a "
            "temporary workaround available."
        ),
        "escalation_target": "Application Support / L2 Engineering",
    },
    "SEV 4": {
        "label": "SEV 4 - Low",
        "sla": "Routine (<= 24 hours)",
        "criteria": (
            "Minor UI glitch, cosmetic issue, single-user request, or informational query "
            "with minimal operational impact."
        ),
        "escalation_target": "IT Helpdesk / Backlog Triage",
    },
}

SEVERITY_LEVELS: List[str] = ["SEV 1", "SEV 2", "SEV 3", "SEV 4"]

# Standard Response Teams
RESPONSE_TEAMS: Dict[str, str] = {
    "secops": "Security Operations (SecOps / CSIRT)",
    "sre": "Platform / SRE Team",
    "dba": "Database Administration (DBA)",
    "auth": "Authentication & Identity Team",
    "app_support": "Application Support (L2)",
    "helpdesk": "IT Helpdesk (L1)",
}
