"""Five synthetic incident scenarios spanning SEV 1 to SEV 4, security, and secret masking."""

from typing import Dict, List

SYNTHETIC_SCENARIOS: List[Dict[str, str]] = [
    {
        "id": "SCEN-1",
        "title": "SEV 1 — Complete Production Checkout Outage",
        "channel": "Ticketing Tool",
        "reporter_name": "Rohan Mehta",
        "reporter_contact": "rohan.mehta@campusmart.example",
        "expected_severity": "SEV 1",
        "expected_team": "Platform / SRE Team",
        "description": (
            "URGENT: Since 09:15 UTC, the Checkout API and Payment Gateway are experiencing a "
            "complete outage. All customers on web and mobile receive HTTP 503 Service Unavailable "
            "when clicking Pay Now. Order volume dropped to zero and 100% of users are blocked "
            "from completing purchases."
        ),
    },
    {
        "id": "SCEN-2",
        "title": "SEV 1 — Active Ransomware & Unauthorized Access",
        "channel": "Email",
        "reporter_name": "Priya Nair",
        "reporter_contact": "priya.nair@college-it.example",
        "expected_severity": "SEV 1",
        "expected_team": "Security Operations (SecOps / CSIRT)",
        "description": (
            "Subject: Suspected ransomware on Finance File Server!\n"
            "Started around 11:05 UTC. Multiple files on the shared Finance File Server were "
            "suddenly encrypted with a .locked extension and an unknown admin login indicates "
            "unauthorized access from an external IP. Entire finance department cannot access "
            "payroll records and possible data breach / exfiltration is feared."
        ),
    },
    {
        "id": "SCEN-3",
        "title": "SEV 2 — High Error Rate + Accidental Credential Leak",
        "channel": "Ticketing Tool",
        "reporter_name": "Kabir Sharma",
        "reporter_contact": "kabir.dev@college-it.example",
        "expected_severity": "SEV 2",
        "expected_team": "Security Operations (SecOps / CSIRT)",
        "description": (
            "Starting at 13:40 UTC, the Student Auth Portal is showing major degradation and "
            "high error rates (HTTP 502 timeouts) affecting multiple departments during lab login. "
            "I tried testing locally with api_key=sk-proj-DEMO00001111222233334444 and "
            "password=DemoPass_NotReal99 on postgres://svc_user:DbDemoPass_01@auth-db.internal:5432/auth "
            "but requests keep timing out."
        ),
    },
    {
        "id": "SCEN-4",
        "title": "SEV 3 — Reporting CSV Export Bug (Workaround Available)",
        "channel": "Email",
        "reporter_name": "Sneha Verma",
        "reporter_contact": "sneha.verma@college-it.example",
        "expected_severity": "SEV 3",
        "expected_team": "Application Support (L2)",
        "description": (
            "Hi IT Support, since yesterday at 16:30 IST, the Reporting Dashboard CSV export "
            "button has been failing on Safari browsers for a small group of faculty members. "
            "Opening the dashboard in Google Chrome works as a temporary workaround."
        ),
    },
    {
        "id": "SCEN-5",
        "title": "SEV 4 — Minor Student Portal Footer Typo",
        "channel": "Web Form",
        "reporter_name": "Ananya Joshi",
        "reporter_contact": "ananya.joshi@student.example",
        "expected_severity": "SEV 4",
        "expected_team": "IT Helpdesk (L1)",
        "description": (
            "Minor UI notice on the Student Portal home page: the footer copyright text still "
            "says '2024' instead of '2026'. Everything else works normally with no user impact."
        ),
    },
]
