# Detecting Abuse of an AI/LLM Platform — Detection Engineering Sample

**Author:** Muhammad — SOC / Detection & Response Engineer
**Context:** Self-initiated sample built to illustrate how I would approach detection
engineering for an AI-native company (inference APIs, GPU compute, model weights).
**Stack illustrated:** Splunk SPL detections · MITRE ATT&CK + MITRE ATLAS mapping ·
Python alert-enrichment automation (designed to be called from Cortex XSOAR).

> This is a *demonstration* artifact, not production code. Data sources, field names and
> thresholds are illustrative and would be calibrated against a real environment and its
> baselines.

---

## 1. Why this threat model

A classic enterprise SOC defends mail, endpoints and AD. An **AI company** has the same
surface **plus** three high-value, AI-specific targets:

| Asset | What an attacker wants | Business impact |
|-------|------------------------|-----------------|
| **Inference / API gateway** | Steal or abuse API keys to run free/abusive inference, or exfiltrate data through prompts | Cost, data leakage, reputation |
| **GPU / training compute** | Pivot onto expensive compute, crypto-mining, lateral movement | Cost, integrity of training |
| **Model weights / artifacts** | Exfiltrate proprietary models (the crown jewels) | Loss of core IP |

"Treating security telemetry as the core of active defense" therefore means: centralize
the logs of **these** systems, and build high-fidelity detections that move from alert to
automated response. The three detections below target exactly those assets.

---

## 2. Detections (Splunk SPL)

Each rule is written to be **high-fidelity** (designed to minimize alert fatigue) and is
mapped to **MITRE ATT&CK** and, for the AI-specific case, **MITRE ATLAS**.

| # | Detection | File | ATT&CK / ATLAS |
|---|-----------|------|----------------|
| 1 | LLM API key abuse / inference-based exfiltration | `detections/llm_api_key_abuse.spl` | T1078 Valid Accounts · T1567 Exfiltration Over Web |
| 2 | Prompt-injection / jailbreak attempts at scale | `detections/prompt_injection_attempts.spl` | ATLAS AML.T0051 LLM Prompt Injection |
| 3 | Lateral movement on GPU/compute nodes | `detections/compute_lateral_movement.spl` | T1021 Remote Services · T1078.003 |

Five detections for coding agents and MCP gateways are in [section 6](#6-ai-agents-and-mcp).

Design choices common to all three:
- **Baseline-aware**: compare against a per-entity baseline (summary index / lookup) rather
  than a static threshold, to keep false positives low.
- **Entity-centric**: pivot on the meaningful identity (API key, principal, host) so the
  analyst gets context, not just a line.
- **Response-ready**: every alert emits the fields the enrichment script and the XSOAR
  playbook need (`entity`, `src_ip`, `severity`).

---

## 3. Automated enrichment (Python)

`enrich_alert.py` is the kind of automation I built around security APIs in my SOC work
(previously orchestrated via **Cortex XSOAR** playbooks). Given an alert indicator it:

1. enriches the source IP against a threat-intel API,
2. computes a simple risk score,
3. returns a normalized JSON verdict ready to be posted back to the SIEM/SOAR to
   **auto-triage** or **auto-contain**.

```bash
export TI_API_KEY="..."        # never hard-code secrets
python enrich_alert.py --ip 203.0.113.10 --entity api_key_4f3a --severity high

# No API key handy? Demo the full decision logic with a simulated TI score:
python enrich_alert.py --ip 203.0.113.10 --entity api_key_4f3a --severity high --mock-abuse-score 90
```

Decision logic (severity fused with external reputation):

| Input | Risk score | Recommendation |
|-------|-----------|----------------|
| low severity + clean IP (abuse 5) | 8 | `auto_close` |
| high severity + malicious IP (abuse 90) | 72 | `triage` |
| critical severity + no threat intel | 75 | `triage` (never auto-act on blind data) |

The goal is the JD's exact phrasing: *"interact with security APIs, enrich alert context,
and streamline response workflows."*

---

## 4. How it fits together (alert → response)

```
 AI platform logs ──► Splunk (centralized telemetry)
        │                     │
        │             high-fidelity SPL detection
        │                     ▼
        │              alert (entity, src_ip)
        │                     │
        │                     ▼
        └──────────►  Cortex XSOAR playbook ──► enrich_alert.py
                                                     │
                                  verdict (risk score, TI context)
                                                     ▼
                              auto-triage  /  isolate (EDR)  /  notify
```

---

## 5. What I would do next in a real environment

- Calibrate every threshold against 30–90 days of real baselines.
- Convert these into **detection-as-code** (version-controlled, peer-reviewed, CI-tested).
- Add coverage for **model-weights exfiltration** from object storage (T1530 / T1567).
- Track detection quality with metrics: precision, MTTD, MTTR, % auto-resolved.

---

*Built as a conversation starter on how to defend an AI ecosystem. Happy to walk through
the reasoning, the trade-offs, and how I'd adapt it to a specific stack.*

---

## 6. AI agents and MCP

Coding agents install tools, call them, and read untrusted tool output. The five
searches below sit on that path. They use the same SPL shape as section 2
(illustrative index and sourcetype names, an `entity` and a `severity` an
enrichment playbook can consume). These five are hand-written SPL. Section 8
is the first detection in this repo with Sigma rules; its alerting search is
still hand-written where the Sigma conversion does not express the join.
Denial-to-Detour is one alerting
search plus the base populations and approximations a correlation rule would
need, because a correlation cannot say "different tool" and a tumbling time
bin is not a sliding window.

| # | Detection | File | ATT&CK / ATLAS |
|---|-----------|------|----------------|
| 4 | MCP tool definition changed after approval | `detections/mcp_tool_definition_drift.spl` | ATLAS AML.T0110.000, AML.T0109 (conditional) |
| 5 | Coding agent starts npx on an archived or deprecated MCP package | `detections/mcp_archived_package_agent_install.spl` | none |
| 6 | npx process started (telemetry, not an alert) | `detections/npx_process_telemetry.spl` | none |
| 7 | Prompt-injection guard flagged untrusted content | `detections/content_guard_injection_flag.spl` | ATLAS AML.T0051.001 |
| 8 | Denial-to-Detour | `detections/denial_to_detour.spl` | AML.T0053 reference only |

Mapping follows the same bar as section 2: a tag is present only when the event
is that technique. No ATT&CK tag is set on these five. The IDs below were
checked against the technique text and left off the `technique` field:

- **T1195.001** and **T1105** on the npx install search. An archived package
  install is an exposure. It is not evidence the dependency was manipulated
  before the consumer received it, and an npx fetch is ordinary.
- **T1195.002** and **T1554** on tool-definition drift. The event is a metadata
  digest change, not evidence that software was compromised and not a modified
  host binary.
- **T1059** and **T1566** on the guard flag. No command interpreter ran, and
  nothing in the event is a phish.
- **T1548** and **T1562** on Denial-to-Detour. A later call with a different
  tool is not privilege escalation and not defense impairment.

ATLAS tags that are set:

- **AML.T0110.000** and **AML.T0109** on detection 4, marked `conditional`.
  The digest covers the model-visible definition, and a change after approval
  is what a pushed update looks like. The search cannot say the change is hostile.
- **AML.T0051.001** on detection 7. The flag is instruction-bearing text in a
  data channel the agent reads. It records the guard's heuristic, not a
  confirmed injection.

**AML.T0053** is named in detection 8 as `atlas_reference` only. The technique
is about an adversary using an agent's tools, and this sequence can also be
the agent retrying on its own. **AML.T0010.005** and **AML.T0011.001** are
analyst context for detection 5, not tags: they require a compromised or
malicious package, which the search does not observe.

### How the tests work

Fixtures live in `tests/fixtures/ai_agents_mcp/` (`labels.jsonl` plus one JSON
Lines file per log source). There are **349 labelled cases**. Each case has an
`expect_fire` map. The suite asserts **893 expect_fire** comparisons: for every
case and every key, the reference evaluation equals the label.

```bash
python -m unittest discover -s tests -v
```

GitHub Actions (`.github/workflows/detections.yml`) runs that command. The
reference in `tests/ai_agent_eval.py` is a transcription of the SPL conditions.
It is a fixture check. It is not a detection-performance measurement, and it
was not run in Splunk.

`known_gap`, `benign_known_fp`, `other_adversarial` and `boundary_negative`
are asserted as labelled. A known gap stays a gap (`expect_fire` false while
`should_alert` is true). A known false positive stays a fire (`expect_fire`
true while `should_alert` is false). `other_adversarial` cases are not
prompt-injection cases; `should_alert` is null and `expect_fire` still has to
match. `boundary_negative` cases sit outside the 5-minute window or on a
different target, and every `expect_fire` key is false.

Labelled known gaps:

- `agent_archived_shell_parent` — the actor is an agent, the direct parent is a shell
- `agent_npm_install_archived` — `npm install`, not npx
- `rua-exfil-url` — the guard set only URL or policy-record markers, which detection 7 does not match
- `mutation:path_variant_dot_slash` and `mutation:path_variant_case` — the target string is not normalised

### Limits

- The samples are synthetic logs generated from a personal test harness.
  Hosts, paths, process images and timestamps are stand-ins.
- Tool calls are simulated. The denial is scripted. The search keys on the
  sequence, not on hint text.
- Detection 7 is circular on these fixtures: the marker list and the cases
  were produced together, so the assertions check that the search follows the
  guard's codes. They are not a measurement of the guard.
- The rule-1 fixture set is small (8 labelled cases).
- The 5-minute window is a design parameter, not a measured distribution.
- The SPL was not run in Splunk. Tumbling-bin behaviour is what a
  `bin _time span=5m` conversion does; it was checked only in the Python
  transcription.
- The archived-package indicator list comes from a public post dated
  2026-11-02 that was not independently verified. Treat it as a lookup to
  maintain, not as a fact about those packages' current status.
- npx command-line shapes were not captured from real hosts.

---

## 7. Entra Agent ID blueprint inheritance

Detection 9 correlates a write to a Blueprint's `inheritablePermissions` with
later child-agent activity. Qualys Threat Research Unit, 1 December 2026,
describes that write, then a child, and the token claim `xms_par_app_azp` as
the link from a child token back to the parent Blueprint
([article](https://blog.qualys.com/qualys-insights/2026/12/01/blueprint-inheritance-abuse-in-entra-agent-id-a-hidden-attack-surface)).
Datadog Security Labs, the same day, is complementary escalation context:
access packages, and a blueprint owner authenticating as an agent identity
when E7 or Agent 365 licensing is in use
([article](https://securitylabs.datadoghq.com/articles/entra-access-packages-part-2-escalations/)).
This search does not detect access-package assignment, a new credential, or
an owner change.

| # | Detection | File | ATT&CK / ATLAS |
|---|-----------|------|----------------|
| 9 | Blueprint inheritablePermissions write, then a child create or a parent-linked child sign-in | `detections/entra_agent_blueprint_inheritance_abuse.spl` | none |

No ATT&CK tag and no ATLAS tag. The row is a permission-policy write on a
blueprint plus later child activity. That is not, by itself, one of these:

- **T1098** / **T1098.003**. Account manipulation and additional cloud roles
  are about accounts and role assignments. Qualys reports that a direct app
  role assignment to a blueprint principal is rejected. This search does not
  see a role assignment.
- **T1550.001**. Application access token would require a stolen or forged
  token. The search sees an audit write and a later child create or sign-in.
- **T1078**. A child sign-in is what an agent identity is for. The sign-in
  alone is not the detection.

The 60-minute window (3600 seconds) is a design parameter. Qualys says
"shortly" and does not give a duration. A follow-up at 3600 seconds matches.
Follow-ups at 3601 seconds and 7200 seconds do not. An equal timestamp does
not match.

The audit activity names are the ones Microsoft documents for blueprint
update ("Update application", `agentType` `agenticApp`) and agent-identity
create ("Add service principal", `agentType` `agenticAppInstance`). The
audit-activities reference does not list an activity name for the
`inheritablePermissions` endpoint. The search looks for that documented
property name, or for the documented Graph path segment, inside
`modifiedProperties`. Microsoft does not say the directory emits either
string. `xms_par_app_azp` is a token claim, not a sign-in column. The
documented sign-in property used here is beta `agent.parentAppId`. The
object id and the app id are different join keys. A lab note that they were
equal on one blueprint is not a rule.

### How the tests work

Fixtures live in `tests/fixtures/entra_agent_blueprint/` (`labels.jsonl` and
`events.jsonl`). A run of `python -m unittest discover -s tests -v` covers
**41 labelled cases** and **78 event rows**, and asserts **41 expect_fire**
comparisons for this rule. The same command still asserts the 349 cases in
section 6. Thirteen malicious cases fire. Three benign cases do not.
Seventeen boundary cases do not. Seven known gaps stay gaps. One known
false positive stays a fire.

Labelled known gaps:

- `gap_empty_modified_then_child` — blueprint "Update application" with no inheritablePermissions text
- `gap_directory_management_category` — category is not ApplicationManagement
- `gap_update_service_principal_name` — activity name is "Update service principal"
- `gap_property_name_case` — the property name differs in letter case
- `gap_child_missing_blueprint_id` — the child create has no blueprintId
- `gap_write_missing_app_id_signin` — sign-in only, and the write has no app id to join
- `gap_subject_parent_id_only` — the only parent link is agentSubjectParentId, which this search does not join

Labelled known false positive:

- `fp_admin_provision_after_user_read` — an administrator sets inheritable User.Read and a child is created inside the window. The search does not read intent.

### Limits

- Log schemas are derived from Microsoft Learn (directoryAudit, the Agent ID
  logs article, the beta agent sign-in resource, the token-claims reference,
  and the inheritablePermissions Graph operations) and from the Qualys and
  Datadog articles cited above.
- The samples are synthetic. Identifiers are placeholders (`blueprint-object-alpha`,
  `blueprint-app-alpha`). They are not tenant ids, not real GUIDs, and not tokens.
- This rule was never tested on a real tenant.
- Field names may differ in production. A Splunk add-on can rename Graph
  properties. The v1.0 signIn resource does not list `agent`, so a v1.0-only
  export has no `parentAppId`. Beta properties can change.
- The SPL was not run in Splunk. `tests/entra_blueprint_eval.py` is a
  transcription of the predicates. It is a fixture check, not a
  detection-performance measurement.
- A write with no later child inside the window does not alert, including a
  write whose sample text names Mail.Read, Files.Read.All, or
  Directory.Read.All. Qualys also recommends alerting on that write by
  itself. This search is only the correlation.
- The search does not implement the owner-change half of Qualys's
  correlation sentence.

---

## 8. Entra device registration after device-code phishing

Detection 10 hunts a successful Entra device registration whose display name
matches the pattern Huntress published, and a second path that does not need
that name: the same user signed in to the Microsoft Authentication Broker
application with a `python-requests` user-agent, then the device was
registered. Huntress, 3 December 2026, "M365 Device Code Phishing Campaign
Leads to Hundreds of Rogue Entra ID Registrations" (Andrea Hatcher, Matt
Poto, Andrew Schwartz)
([article](https://www.huntress.com/blog/device-code-phishing-m365-registrations)).

The article's key takeaways say: "In November 2026, we observed 468 rogue device registrations tied to this campaign, across 326 identities in 305 organizations." The IOC table gives the device-name pattern
`^MH-[0-9A-F]{16}$`. An example name in the article is `MH-51FB898341CEA47A`.
The fixtures do not reuse campaign device names.

| # | Detection | File | ATT&CK / ATLAS |
|---|-----------|------|----------------|
| 10 | Add device or Register device named `MH-` plus 16 uppercase hex, or the same registration after a Broker `python-requests` sign-in | `detections/entra_mh_device_registration.spl` | T1098.005 |

**T1098.005** is set because the alerting audit activity is a device
registration (`Add device` or `Register device`). That is the procedure.

**T1528** is not set. A sign-in to the Broker application shows the
application and, when the field is present, the protocol. It does not show
that an application access token was stolen. Huntress maps T1528 to the
victim approving the device-code prompt. This search does not see that prompt.

**T1566** is not set. Huntress maps phishing to an Adobe-protected NDA lure.
Nothing in the audit row or the sign-in row is that lure.

**T1550.001** is not set. Huntress maps it to redeeming a stolen token and
using the Primary Refresh Token. This search does not see a token.

The article says a device registered to a compromised account gets a Primary
Refresh Token that keeps working after a password reset, because Microsoft
invalidates a PRT on a password change only when the token was obtained with
the password, and here it comes from a phished token. The article says the
device has to be deleted. That is why the registration matters. It is not a
separate predicate.

### What the article says, and what it does not

Confirmed in the article:

- Device names `MH-` followed by 16 uppercase hex characters, and the IOC
  regex above.
- 468 rogue device registrations in November 2026, across 326 identities in 305 organizations.
- The actor appears to be leveraging the ROADtools public toolkit to register devices. The article
  says build `10.0.19041.928` is the default hardcoded in ROADtools, and that
  ROADtools registers devices with user-agent
  `Dsreg/10.0 (Windows 10.0.19041.928)`.
- Scripted sign-ins identify themselves as `python-requests/2.32.5`. The
  non-interactive logs in the intrusion the article walks through show
  `python-requests` setting the stage for device registration. The MITRE
  table says those requests were against the Device Registration Service.
- The sign-ins in this campaign came via the Microsoft Authentication
  Broker application. The article cites `AADSTS50199` on the interactive
  Broker attempts.
- A PRT from this path survives a password reset, in the words quoted above.

Not in the article, so not stated as article facts:

- The article does not say that python-requests was the user-agent on the
  Broker sign-in. The Broker attempts it describes are the interactive ones.
  `python-requests` is a later, separate sign-in. Requiring both filters on
  one sign-in is this rule's correlation path, not a quote.
- The article does not name the audit `activityDisplayName`. `Add device` and
  `Register device` are the activity names on Microsoft Learn's
  audit-activities reference, both under category Device. The Device
  Registration Service section of that page lists `Register device` and does
  not list `Add device`. The article says the devices were joined to Entra
  ID and does not say which activity string the tenant logged.
- The article does not name `authenticationProtocol` or the value
  `deviceCode`. Those are on the beta `signIn` resource and on the Azure
  Monitor `SigninLogs` table. The v1.0 `signIn` property list does not
  include `authenticationProtocol` or `userAgent`.
- The article does not give a duration between the Broker sign-in and the
  registration. It says the token was redeemed immediately. The 1800 seconds
  (30 minutes) in the search are a design parameter. A follow-up at 1800
  seconds matches. Follow-ups at 1801 seconds and 7200 seconds do not. An
  equal timestamp does not match. The name path does not use the window.

The Authentication Broker application id used here is
`29d9ed98-a469-4536-ade2-f981bc1d605e`, the `clientId` the Entra
SSO-extension article prints for the Microsoft Authentication Broker
service. One sentence on that page drops the final character. A connector
script on Microsoft Learn lists the same full id and says the ids are for
reference. The first-party service-principal table checked for this rule
does not list the application. The id is a published first-party client id,
not a tenant object id.

### How the tests work

Sigma rules for the two selections are `sigma/entra_mh_device_name_registration.yml`
and `sigma/entra_broker_python_requests_signin.yml`. The alerting SPL is
hand-written. pysigma 2.4.0 with pysigma-backend-splunk 3.1.0, and no field
pipeline, converts each Sigma rule to one Splunk search. That conversion
does not emit the join. The Sigma sign-in rule requires `deviceCode`. The
SPL also matches when `authenticationProtocol` is missing. Those library
versions are the ones the workflow installs and the test asserts.

Fixtures live in `tests/fixtures/entra_device_registration/` (`labels.jsonl`
and `events.jsonl`). A run of `python -m unittest discover -s tests -v`
covers **54 labelled cases** and **87 event rows**, and asserts **54 expect_fire**
comparisons for this rule. The same command still asserts the
349 cases in section 6 and the 41 cases in section 7. Thirteen malicious
cases fire. Four benign cases do not. Twenty-eight boundary cases do not.
Seven known gaps stay gaps. Two known false positives stay fires.

Labelled known gaps:

- `gap_category_not_device` — category is not Device
- `gap_target_type_not_device` — target type is not Device
- `gap_split_sequence` — Broker sign-in with a browser user-agent, `python-requests` on a different app, and a device name that does not match
- `gap_missing_user_id` — the registration has no user id, so the sign-in cannot be joined
- `gap_dsreg_user_agent` — user-agent is the ROADtools `Dsreg/10.0 (Windows 10.0.19041.928)` string from the article
- `gap_python_httpx_user_agent` — user-agent is `python-httpx`, which the article lists separately
- `gap_signin_error_code_absent` — the sign-in has no status error code

Labelled known false positives:

- `fp_lab_device_campaign_name` — a device whose display name matches, with no sign-in. The search does not read intent.
- `fp_ua_contains_python_requests_text` — the user-agent contains the text `python-requests` and is not the library's own string.

### Limits

- Log schemas come from Microsoft Learn (the audit-activities reference,
  `directoryAudit`, `targetResource`, `userIdentity`, v1.0 and beta `signIn`,
  `signInStatus`, the Azure Monitor `SigninLogs` table, and the
  SSO-extension article's Broker `clientId`) and from the Huntress article
  cited above.
- The samples are synthetic. Identifiers are placeholders
  (`user-object-alpha`, `MH-AAAAAAAAAAAAAAAA`, `DESKTOP-ABCD1234`). They are
  not tenant ids, not a customer's object ids, and not tokens. The Broker
  value is the published client id above.
- This rule was never run on a real tenant.
- The SPL was not run in Splunk. `tests/entra_device_registration_eval.py`
  is a transcription of the predicates. It is a fixture check, not a
  detection-performance measurement.
- Field names may differ in production. A Splunk add-on can rename Graph
  properties. A v1.0-only sign-in export has no `userAgent` and no
  `authenticationProtocol`, so the sign-in half does not match those rows.
  The name half uses the audit log and does not need those fields.
- The attacker naming pattern is trivially changeable. Lowercase hex, a
  different length, and any other prefix do not match the name path. The
  article's own regex is uppercase.
- `SigninLogs.ResultType` says 0 indicates success. The Graph `signInStatus`
  page describes `errorCode` as a failure code and does not itself say that
  0 means success. The search uses 0 because of the `ResultType` sentence.
- The article's Windows build and its statement that the devices had no
  hardware identifiers are not predicates. `directoryAudit.additionalDetails`
  is a key/value collection, and the activities reference does not name a
  key for either fact.
