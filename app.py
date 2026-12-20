"""Streamlit frontend for Case Study 159: Incident Report Summarization and Escalation."""

import hashlib
from typing import Any, Dict

import pandas as pd
import streamlit as st

from ai_extractor import SYSTEM_PROMPT, extract_incident_details
from config import (
    GEMINI_API_KEY,
    INTAKE_CHANNELS,
    SEVERITY_LEVELS,
    SEVERITY_MATRIX,
)
from database import (
    confirm_incident_severity,
    get_utc_timestamp,
    init_db,
    list_incidents,
    save_incident,
)
from redactor import redact_text
from scenarios import SYNTHETIC_SCENARIOS
from severity_rules import (
    build_escalation_flags_for_confirmed_severity,
    evaluate_incident,
)

st.set_page_config(
    page_title="Case Study 159 — Incident Summarization & Escalation",
    page_icon="🛡️",
    layout="wide",
)

# Ensure SQLite schema exists on startup
init_db()

# Initialize session state keys cleanly
for key, default in {
    "form_channel": INTAKE_CHANNELS[0],
    "form_reporter_name": "",
    "form_reporter_contact": "",
    "form_description": "",
    "draft_triage": None,
    "last_saved_notice": None,
}.items():
    if key not in st.session_state:
        st.session_state[key] = default


def _load_scenario_into_form(scenario: Dict[str, str]) -> None:
    """Populate the submission form with a synthetic test scenario."""
    st.session_state["form_channel"] = scenario["channel"]
    st.session_state["form_reporter_name"] = scenario["reporter_name"]
    st.session_state["form_reporter_contact"] = scenario["reporter_contact"]
    st.session_state["form_description"] = scenario["description"]
    st.session_state["draft_triage"] = None
    st.session_state["last_saved_notice"] = None


def _severity_badge(sev: str) -> str:
    colors = {
        "SEV 1": "🔴 SEV 1",
        "SEV 2": "🟠 SEV 2",
        "SEV 3": "🟡 SEV 3",
        "SEV 4": "🟢 SEV 4",
    }
    return colors.get(sev, sev)


# ---------------- Sidebar ----------------
st.sidebar.title("🛡️ Incident Triage Settings")
st.sidebar.caption("Case Study No. 159 — IT Support Automation")

env_key_available = bool(GEMINI_API_KEY and GEMINI_API_KEY != "your_gemini_api_key_here")
session_api_key = st.sidebar.text_input(
    "Gemini API Key (Session Only)",
    type="password",
    placeholder="Paste key or configure .env",
    help="Stored only in browser session memory; never written to disk or hardcoded.",
)
use_fallback = st.sidebar.checkbox(
    "Use Local Fallback Mode (Offline Demo)",
    value=not (env_key_available or bool(session_api_key.strip())),
    help="Uses deterministic local extraction when no API key is configured.",
)

effective_key = session_api_key.strip() or (GEMINI_API_KEY if env_key_available else "")
if use_fallback or not effective_key:
    st.sidebar.info("Mode: **Local Fallback Extractor** (no external AI calls)")
else:
    st.sidebar.success("Mode: **Live Gemini AI API**")

st.sidebar.divider()
st.sidebar.subheader("Quick-Load Synthetic Scenarios")
for scen in SYNTHETIC_SCENARIOS:
    if st.sidebar.button(scen["title"], key=f"sidebar_{scen['id']}", use_container_width=True):
        _load_scenario_into_form(scen)
        st.rerun()


# ---------------- Main Header ----------------
st.title("Incident Report Summarization & Escalation")
st.caption(
    "Automated multi-channel IT incident intake, secret redaction, AI extraction, "
    "SEV 1–4 matrix assessment, human confirmation, and responder routing."
)

tab_submit, tab_dashboard, tab_matrix, tab_checklist = st.tabs(
    [
        "1. Submit & Triage Incident",
        "2. Incident Dashboard",
        "3. Severity Matrix & Scenarios",
        "4. Security Test Checklist",
    ]
)


# ---------------- TAB 1: Submit & Triage ----------------
with tab_submit:
    if st.session_state["last_saved_notice"]:
        st.success(st.session_state["last_saved_notice"])

    st.subheader("Step 1: Incident Intake Form")
    with st.form("incident_intake_form"):
        col1, col2, col3 = st.columns(3)
        with col1:
            channel = st.selectbox(
                "Source Channel",
                options=INTAKE_CHANNELS,
                index=INTAKE_CHANNELS.index(st.session_state["form_channel"]),
            )
        with col2:
            reporter_name = st.text_input(
                "Reporter Name",
                value=st.session_state["form_reporter_name"],
                placeholder="e.g., Asha Kulkarni",
            )
        with col3:
            reporter_contact = st.text_input(
                "Reporter Email / Ticket ID",
                value=st.session_state["form_reporter_contact"],
                placeholder="e.g., asha@campus.edu or TKT-402",
            )

        raw_description = st.text_area(
            "Incident Report Description",
            value=st.session_state["form_description"],
            height=160,
            placeholder=(
                "Paste the raw form submission, email body, or ticket description. "
                "Any passwords, API keys, or tokens will be automatically masked before AI analysis."
            ),
        )
        submitted_analyze = st.form_submit_button("Analyze & Generate Triage Draft", type="primary")

    if submitted_analyze:
        st.session_state["form_channel"] = channel
        st.session_state["form_reporter_name"] = reporter_name
        st.session_state["form_reporter_contact"] = reporter_contact
        st.session_state["form_description"] = raw_description
        st.session_state["last_saved_notice"] = None

        if not raw_description.strip():
            st.error("Please enter an incident report description before analyzing.")
        else:
            # 1. Preserve intake timestamp immediately
            submitted_at = get_utc_timestamp()

            # 2. Redact secrets BEFORE sending anything to the AI API
            redaction = redact_text(raw_description)

            # 3. Extract structured fields & summary from redacted text ONLY
            extraction = extract_incident_details(
                redacted_text=redaction.redacted_text,
                channel=channel,
                api_key=effective_key,
                use_fallback_only=use_fallback,
            )

            # 4. Evaluate SEV 1-4 matrix, security escalation, and team routing
            assessment = evaluate_incident(
                redacted_text=redaction.redacted_text,
                extracted_fields=extraction.to_dict(),
                secrets_detected=redaction.secrets_detected,
            )

            st.session_state["draft_triage"] = {
                "channel": channel,
                "reporter_name": reporter_name.strip() or "Anonymous Reporter",
                "reporter_contact": reporter_contact.strip() or "Not provided",
                "submitted_at": submitted_at,
                "original_report": raw_description,
                "redaction": redaction,
                "extraction": extraction,
                "assessment": assessment,
            }

    draft: Dict[str, Any] = st.session_state.get("draft_triage")
    if draft:
        redaction = draft["redaction"]
        extraction = draft["extraction"]
        assessment = draft["assessment"]

        st.divider()
        st.subheader("Step 2: Secret Protection, AI Summary & Rule Assessment")

        if extraction.warning:
            st.warning(extraction.warning)

        if redaction.secrets_detected:
            st.warning(
                f"Secret Protection Triggered: Masked **{redaction.redaction_count}** sensitive item(s) "
                f"({', '.join(redaction.findings)}) BEFORE sending text to the AI model."
            )
        else:
            st.info("Secret Scan Clean: No passwords, API keys, or tokens detected in the report.")

        col_left, col_right = st.columns([3, 2])
        with col_left:
            st.markdown("**Standardized AI Summary (Sanitized)**")
            st.write(extraction.summary)

            st.markdown("**Extracted Structured Fields**")
            st.table(
                pd.DataFrame(
                    [
                        {"Field": "Affected Service", "Value": extraction.affected_service},
                        {"Field": "Symptoms", "Value": extraction.symptoms},
                        {"Field": "Start Time", "Value": extraction.start_time},
                        {"Field": "User Impact", "Value": extraction.user_impact},
                        {"Field": "Security Indicators", "Value": extraction.security_indicators},
                    ]
                )
            )

            with st.expander("View Sanitized Text Sent to AI"):
                st.code(redaction.redacted_text, language="text")

        with col_right:
            st.markdown("**Severity & Escalation Assessment**")
            st.metric("Suggested Severity", _severity_badge(assessment.suggested_severity))
            st.caption(assessment.severity_reason)

            if assessment.is_security_incident:
                st.error(
                    "**SECURITY INCIDENT DETECTED**\n\n"
                    f"Indicators: {', '.join(assessment.security_indicators_found)}"
                )
            else:
                st.success("No active security incident indicators detected.")

            st.markdown("**Escalation Flags**")
            if assessment.escalation_flags:
                st.write(", ".join(f"`{flag}`" for flag in assessment.escalation_flags))
            else:
                st.write("`STANDARD_TRIAGE`")

            st.markdown("**Recommended Response Team**")
            st.info(f"**Primary:** {assessment.recommended_team}")
            if assessment.secondary_teams:
                st.write(f"**Secondary:** {', '.join(assessment.secondary_teams)}")
            st.caption(assessment.routing_reason)

        st.divider()
        st.subheader("Step 3: Human Severity Confirmation & Save")
        with st.form("human_confirm_form"):
            c1, c2 = st.columns(2)
            with c1:
                confirmed_sev = st.selectbox(
                    "Confirm or Override Severity Level",
                    options=SEVERITY_LEVELS,
                    index=SEVERITY_LEVELS.index(assessment.suggested_severity),
                )
                reviewer_name = st.text_input(
                    "Confirming Responder Name",
                    placeholder="e.g., Omkar (L2 On-Call)",
                )
            with c2:
                confirmation_notes = st.text_area(
                    "Confirmation / Triage Notes",
                    height=108,
                    placeholder="Optional notes explaining confirmation or severity override...",
                )

            b1, b2 = st.columns(2)
            with b1:
                confirm_save_btn = st.form_submit_button(
                    "Confirm Severity & Route Incident",
                    type="primary",
                    use_container_width=True,
                )
            with b2:
                save_pending_btn = st.form_submit_button(
                    "Save as Pending Confirmation",
                    use_container_width=True,
                )

        if confirm_save_btn or save_pending_btn:
            is_confirmed = bool(confirm_save_btn)
            final_flags = (
                build_escalation_flags_for_confirmed_severity(
                    confirmed_sev,
                    assessment.escalation_flags,
                    assessment.is_security_incident,
                )
                if is_confirmed
                else assessment.escalation_flags
            )
            record = {
                "channel": draft["channel"],
                "reporter_name": draft["reporter_name"],
                "reporter_contact": draft["reporter_contact"],
                "submitted_at": draft["submitted_at"],
                "original_report": draft["original_report"],
                "redacted_report": redaction.redacted_text,
                "secrets_detected": redaction.secrets_detected,
                "redaction_count": redaction.redaction_count,
                "redaction_findings": redaction.findings,
                "ai_summary": extraction.summary,
                "affected_service": extraction.affected_service,
                "symptoms": extraction.symptoms,
                "start_time": extraction.start_time,
                "user_impact": extraction.user_impact,
                "suggested_severity": assessment.suggested_severity,
                "severity_reason": assessment.severity_reason,
                "confirmed_severity": confirmed_sev if is_confirmed else None,
                "confirmation_status": "Confirmed" if is_confirmed else "Pending Confirmation",
                "confirmed_by": reviewer_name.strip() or "On-Call Responder" if is_confirmed else None,
                "confirmed_at": get_utc_timestamp() if is_confirmed else None,
                "confirmation_notes": confirmation_notes.strip() if is_confirmed else None,
                "is_security_incident": assessment.is_security_incident,
                "escalation_flags": final_flags,
                "recommended_team": assessment.recommended_team,
                "secondary_teams": assessment.secondary_teams,
                "routing_reason": assessment.routing_reason,
                "ai_mode": extraction.ai_mode,
            }
            new_id = save_incident(record)
            status_msg = (
                f"Saved & Confirmed Incident #{new_id} as **{confirmed_sev}** — "
                f"Alert routed to **{assessment.recommended_team}**."
                if is_confirmed
                else f"Saved Incident #{new_id} as **Pending Human Confirmation**."
            )
            st.session_state["last_saved_notice"] = status_msg
            st.session_state["draft_triage"] = None
            st.rerun()


# ---------------- TAB 2: Incident Dashboard ----------------
with tab_dashboard:
    st.subheader("Incident Operations Dashboard")

    all_incidents = list_incidents()
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Incidents", len(all_incidents))
    m2.metric(
        "SEV 1 Critical",
        sum(1 for i in all_incidents if (i["confirmed_severity"] or i["suggested_severity"]) == "SEV 1"),
    )
    m3.metric(
        "Security Escalations",
        sum(1 for i in all_incidents if i["is_security_incident"]),
    )
    m4.metric(
        "Pending Confirmation",
        sum(1 for i in all_incidents if i["confirmation_status"] != "Confirmed"),
    )

    f1, f2 = st.columns([2, 2])
    with f1:
        sev_filter = st.selectbox("Filter by Effective Severity", ["ALL"] + SEVERITY_LEVELS)
    with f2:
        sec_only = st.checkbox("Show Security Incidents Only", value=False)

    filtered = list_incidents(severity_filter=sev_filter, security_only=sec_only)

    if not filtered:
        st.info("No incidents match the selected filters yet. Submit an incident in Tab 1 to get started.")
    else:
        table_rows = [
            {
                "Code": row["incident_code"],
                "Submitted (UTC)": row["submitted_at"],
                "Channel": row["channel"],
                "Service": row["affected_service"],
                "Suggested": row["suggested_severity"],
                "Confirmed": row["confirmed_severity"] or "Pending",
                "Security Flag": "YES" if row["is_security_incident"] else "No",
                "Secrets Masked": row["redaction_count"],
                "Routed Team": row["recommended_team"],
                "Status": row["confirmation_status"],
            }
            for row in filtered
        ]
        st.dataframe(pd.DataFrame(table_rows), use_container_width=True, hide_index=True)

        st.divider()
        st.subheader("Incident Detail & Audit Inspector")
        code_map = {f"{r['incident_code']} — {r['affected_service']} ({r['submitted_at']})": r for r in filtered}
        selected_label = st.selectbox("Select Incident to Inspect", list(code_map.keys()))
        inc = code_map[selected_label]

        d1, d2 = st.columns([3, 2])
        with d1:
            st.markdown(f"### {inc['incident_code']} ({inc['channel']})")
            st.write(f"**Summary:** {inc['ai_summary']}")
            st.write(f"**Affected Service:** {inc['affected_service']}")
            st.write(f"**Symptoms:** {inc['symptoms']}")
            st.write(f"**Start Time:** {inc['start_time']}")
            st.write(f"**User Impact:** {inc['user_impact']}")
            st.markdown("**Sanitized Report (Secrets Protected)**")
            st.code(inc["redacted_report"], language="text")

        with d2:
            eff_sev = inc["confirmed_severity"] or inc["suggested_severity"]
            st.metric("Effective Severity", _severity_badge(eff_sev))
            st.write(f"**Suggested Severity:** {inc['suggested_severity']}")
            st.write(f"**Confirmation Status:** {inc['confirmation_status']}")
            if inc["confirmed_by"]:
                st.write(f"**Confirmed By:** {inc['confirmed_by']} at `{inc['confirmed_at']}`")
            if inc["confirmation_notes"]:
                st.write(f"**Reviewer Notes:** {inc['confirmation_notes']}")
            st.write(f"**Primary Team:** {inc['recommended_team']}")
            if inc["secondary_teams"]:
                st.write(f"**Secondary Teams:** {', '.join(inc['secondary_teams'])}")
            st.write(
                "**Escalation Flags:** "
                + (", ".join(f"`{f}`" for f in inc["escalation_flags"]) if inc["escalation_flags"] else "`NONE`")
            )

            # Audit proof of original report & timestamp preservation without leaking secrets
            orig_hash = hashlib.sha256(inc["original_report"].encode("utf-8")).hexdigest()[:16]
            with st.expander("Original Report & Timestamp Preservation Audit"):
                st.write(f"- **Immutable Submission Timestamp:** `{inc['submitted_at']}`")
                st.write(f"- **Reporter:** {inc['reporter_name']} ({inc['reporter_contact']})")
                st.write(f"- **Original Report SHA-256 Digest (prefix):** `{orig_hash}...`")
                st.write(f"- **Original Length:** {len(inc['original_report'])} characters")
                st.write(f"- **AI Mode Used:** {inc['ai_mode']}")
                st.caption(
                    "Note: The raw original report is preserved in SQLite (`original_report` column) "
                    "for authorized forensic audit, while all UI summaries and views mask detected secrets."
                )

        if inc["confirmation_status"] != "Confirmed":
            st.markdown("#### Complete Pending Human Confirmation")
            with st.form(f"dashboard_confirm_{inc['id']}"):
                dc1, dc2 = st.columns(2)
                with dc1:
                    new_sev = st.selectbox(
                        "Confirm Severity",
                        options=SEVERITY_LEVELS,
                        index=SEVERITY_LEVELS.index(inc["suggested_severity"]),
                    )
                    who = st.text_input("Responder Name", value="On-Call Engineer")
                with dc2:
                    notes = st.text_input("Confirmation Notes", placeholder="Verified impact and SLA.")
                if st.form_submit_button("Confirm Severity Now", type="primary"):
                    updated_flags = build_escalation_flags_for_confirmed_severity(
                        new_sev,
                        inc["escalation_flags"],
                        inc["is_security_incident"],
                    )
                    confirm_incident_severity(
                        incident_id=inc["id"],
                        confirmed_severity=new_sev,
                        confirmed_by=who,
                        confirmation_notes=notes,
                        escalation_flags=updated_flags,
                    )
                    st.success(f"{inc['incident_code']} confirmed as {new_sev}.")
                    st.rerun()


# ---------------- TAB 3: Severity Matrix & Scenarios ----------------
with tab_matrix:
    st.subheader("Predefined Severity Matrix (SEV 1 – SEV 4)")
    matrix_rows = [
        {
            "Level": sev,
            "Title": info["label"],
            "Target Response SLA": info["sla"],
            "Criteria": info["criteria"],
            "Escalation Target": info["escalation_target"],
        }
        for sev, info in SEVERITY_MATRIX.items()
    ]
    st.table(pd.DataFrame(matrix_rows))

    st.subheader("Five Synthetic Incident Scenarios")
    for scen in SYNTHETIC_SCENARIOS:
        with st.expander(f"{scen['title']} ({scen['channel']})"):
            st.write(f"**Expected Severity:** `{scen['expected_severity']}` | **Expected Team:** {scen['expected_team']}")
            st.code(scen["description"], language="text")
            if st.button(f"Load {scen['id']} into Submission Form", key=f"tab3_{scen['id']}"):
                _load_scenario_into_form(scen)
                st.success(f"Loaded {scen['id']}! Switch to Tab 1 ('Submit & Triage Incident') to analyze it.")

    with st.expander("View Structured AI System Prompt"):
        st.code(SYSTEM_PROMPT, language="text")


# ---------------- TAB 4: Security & Escalation Checklist ----------------
with tab_checklist:
    st.subheader("Security & Escalation Test Checklist")
    st.caption("Use these verification items during testing and college evaluation.")

    checklist_items = [
        ("CHK-01", "API key is loaded from `.env` or session state and never hardcoded in source code."),
        ("CHK-02", "Passwords, API keys, JWTs, and DB credentials are masked BEFORE sending text to the AI API."),
        ("CHK-03", "Generated AI summaries and dashboard views never expose raw secrets or credentials."),
        ("CHK-04", "Original incident report and UTC submission timestamp are preserved immutably in SQLite."),
        ("CHK-05", "AI extracts Affected Service, Symptoms, Start Time, and User Impact into structured fields."),
        ("CHK-06", "Predefined SEV 1–4 matrix suggests appropriate severity with transparent reasoning."),
        ("CHK-07", "Human reviewer can confirm or override suggested severity before/after saving."),
        ("CHK-08", "Security threats (ransomware, breach, credential leak) trigger `SECURITY_ESCALATION_REQUIRED` and route to SecOps."),
        ("CHK-09", "Non-security outages, DB issues, auth issues, and minor bugs route to the appropriate team."),
        ("CHK-10", "All 5 synthetic scenarios (`SCEN-1` to `SCEN-5`) pass end-to-end verification."),
    ]
    for cid, text in checklist_items:
        st.checkbox(f"**{cid}**: {text}", key=f"chk_{cid}")
