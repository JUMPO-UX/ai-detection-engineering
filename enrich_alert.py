#!/usr/bin/env python3
"""
enrich_alert.py — Alert enrichment & auto-triage helper.

Given an alert indicator (source IP + entity), this script:
  1. enriches the IP against a threat-intelligence API,
  2. computes a normalized risk score,
  3. returns a JSON verdict ready to be posted back to a SIEM/SOAR
     (e.g. a Cortex XSOAR playbook) to auto-triage or auto-contain.

Design goals (mirrors how I automate response in a SOC):
  - secrets come from the environment, never hard-coded
  - fail safe: network/API errors degrade to "unknown", never crash the playbook
  - output is machine-readable JSON on stdout

Usage:
    export TI_API_KEY="your_key"
    python enrich_alert.py --ip 203.0.113.10 --entity api_key_4f3a --severity high
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass, asdict
from typing import Optional

import requests

TI_ENDPOINT = "https://api.abuseipdb.com/api/v2/check"
REQUEST_TIMEOUT = 8  # seconds — keep playbooks responsive

# Weight given to the alert's own severity when fusing it with TI reputation.
SEVERITY_WEIGHT = {"low": 10, "medium": 30, "high": 55, "critical": 75}


@dataclass
class Verdict:
    entity: str
    src_ip: str
    abuse_score: Optional[int]      # 0-100 from threat intel, None if unknown
    total_reports: Optional[int]
    country: Optional[str]
    risk_score: int                 # 0-100 fused score
    recommendation: str             # auto_close | triage | contain
    ti_status: str                  # ok | unknown


def query_threat_intel(ip: str, api_key: str) -> dict:
    """Query the TI provider. Returns {} on any failure (fail-safe)."""
    try:
        resp = requests.get(
            TI_ENDPOINT,
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
        return resp.json().get("data", {})
    except (requests.RequestException, ValueError) as exc:
        print(f"[warn] threat-intel lookup failed: {exc}", file=sys.stderr)
        return {}


def compute_risk(abuse_score: Optional[int], severity: str) -> int:
    """Fuse alert severity with external reputation into a 0-100 score."""
    base = SEVERITY_WEIGHT.get(severity.lower(), 30)
    if abuse_score is None:
        return min(base, 100)
    # External reputation contributes up to 100; we take a weighted blend.
    return min(round(0.5 * base + 0.5 * abuse_score), 100)


def recommend(risk: int, ti_status: str) -> str:
    if ti_status == "unknown":
        return "triage"                       # never auto-act on blind data
    if risk >= 80:
        return "contain"
    if risk >= 40:
        return "triage"
    return "auto_close"


def build_verdict(ip: str, entity: str, severity: str, api_key: str,
                  mock_score: Optional[int] = None) -> Verdict:
    if mock_score is not None:
        # Demo/testing only: simulate a threat-intel response without an API call.
        data = {"abuseConfidenceScore": mock_score, "totalReports": 42, "countryCode": "RU"}
    else:
        data = query_threat_intel(ip, api_key) if api_key else {}
    ti_status = "ok" if data else "unknown"
    abuse_score = data.get("abuseConfidenceScore")
    risk = compute_risk(abuse_score, severity)
    return Verdict(
        entity=entity,
        src_ip=ip,
        abuse_score=abuse_score,
        total_reports=data.get("totalReports"),
        country=data.get("countryCode"),
        risk_score=risk,
        recommendation=recommend(risk, ti_status),
        ti_status=ti_status,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Enrich and triage a security alert.")
    parser.add_argument("--ip", required=True, help="Source IP from the alert")
    parser.add_argument("--entity", required=True, help="Alerting entity (api key, user, host)")
    parser.add_argument("--severity", default="medium",
                        choices=list(SEVERITY_WEIGHT.keys()),
                        help="Severity emitted by the detection rule")
    parser.add_argument("--mock-abuse-score", type=int, default=None,
                        help="Demo only: simulate a threat-intel abuse score (0-100) "
                             "without calling the API.")
    args = parser.parse_args()

    api_key = os.environ.get("TI_API_KEY", "")
    if not api_key and args.mock_abuse_score is None:
        print("[warn] TI_API_KEY not set — running in degraded (no-TI) mode.", file=sys.stderr)

    verdict = build_verdict(args.ip, args.entity, args.severity, api_key,
                            mock_score=args.mock_abuse_score)
    print(json.dumps(asdict(verdict), indent=2))
    # Non-zero exit when human action is required — handy for playbook branching.
    return 0 if verdict.recommendation == "auto_close" else 1


if __name__ == "__main__":
    raise SystemExit(main())
