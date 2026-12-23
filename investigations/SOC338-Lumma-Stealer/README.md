# SOC338 — Lumma Stealer: DLL Side-Loading via ClickFix Phishing

| Alert Details | Information |
| --- | --- |
| Alert ID | SOC338 |
| Alert Date | March 13, 2025 |
| Severity | Critical |
| Incident Type | Data Leakage |
| Platform | Hack The Box SOC Range |
| Classification | True Positive |

![Initial alert](evidence/01-initial-alert.png)

## Investigation Summary

A phishing email impersonating Microsoft led to malicious website access and suspicious PowerShell and MSHTA execution on Dylan's workstation. Correlation of endpoint and firewall telemetry confirmed an outbound request to suspected payload delivery infrastructure. The email was removed, the workstation was isolated, and the alert was closed as a True Positive with a 100% simulation success rate. Payload execution, DLL side-loading, and data exfiltration remain unverified.

## 1. Initial Triage

Initial alert triage identified a suspicious Windows 11 Pro upgrade email addressed to Dylan. The device action was **Allowed**. Investigation priorities were email validation, recipient interaction, and potential endpoint compromise.

## 2. Investigation and Findings

### 2.1 Email Analysis

Email Security was queried using the sender address extracted from the alert. The email impersonated Microsoft, offered a free Windows 11 Pro upgrade, and used a countdown timer and multiple hyperlinks to encourage interaction. No attachments were identified.

![Phishing email](evidence/02-phishing-email.png)

The message also instructed the recipient to execute unknown clipboard contents through the Windows Run dialog, consistent with ClickFix social engineering.

![ClickFix instructions](evidence/03-clickfix-instructions.png)

### 2.2 Threat Intelligence

The suspicious URL was extracted from the email and assessed using VirusTotal. Nine of 93 security vendors flagged it as malicious or associated with malware. Combined with the email content, this supported a malicious classification. The reputation report was dated December 8, 2026, after the simulated incident.

![VirusTotal analysis](evidence/04-virustotal-analysis.png)

Following the playbook, the alert's Allowed device action indicated delivery. The malicious email was subsequently removed from the recipient's mailbox.

### 2.3 Network Log Analysis

To determine whether the recipient accessed the phishing site, Log Management was queried for `windows-update[.]site`.

Proxy telemetry showed that internal IP `172.16.17.216` accessed the site on March 13, 2025, at 23:26, receiving HTTP 200 OK. The webmail referrer supported a link to the phishing email. Correlation of the source IP with Endpoint Security asset records identified Dylan's workstation.

![Proxy log](evidence/05-proxy-log.png)

### 2.4 Endpoint Investigation

To determine whether website access led to suspicious execution, endpoint process activity around 23:26 was examined. An Explorer event at 23:26:19 showed an obfuscated PowerShell command with a hidden-window argument and deceptive reCAPTCHA text.

![PowerShell execution](evidence/06-powershell-execution.png)

The MSHTA reference in the command provided a pivot for further process history analysis. At 23:26:20, `mshta.exe` (PID 7284) was recorded with PowerShell as its parent.

![MSHTA process execution](evidence/07-mshta-execution.png)

Additional PowerShell telemetry exposed a command referencing the remote resource `maloy.mp4` on `overcoatpassably[.]shop`.

![Remote resource](evidence/08-mshta-remote-resource.png)

### 2.5 Process-to-Network Correlation

Log Management was queried for the newly identified domain to determine whether the endpoint contacted the suspected payload delivery infrastructure. Firewall telemetry showed an allowed outbound HTTPS GET request from `172.16.17.216` to `172.67.139.19`. The process name and PID matched the MSHTA process in EDR, correlating suspicious execution with the remote request.

![Firewall log](evidence/09-firewall-log.png)

Further review did not establish successful payload retrieval, DLL side-loading, Lumma Stealer execution, or data exfiltration.

## 3. Indicators of Compromise

| Type | Indicator | Context |
| --- | --- | --- |
| Email | `update[@]windows-update[.]site` | Phishing sender |
| Email domain | `windows-update[.]site` | Microsoft impersonation |
| IP address | `132.232.40.201` | SMTP and phishing website infrastructure |
| URL | `hxxps://windows-update[.]site/` | Accessed phishing site |
| URL | `hxxps://overcoatpassably[.]shop/Z8UZbPyVpGfdRS/maloy.mp4` | Suspected payload delivery resource |
| IP address | `172.67.139.19` | Observed outbound destination; not confirmed C2 |

Public URLs and email indicators are defanged to prevent accidental access.

## 4. Incident Response

### Actions Taken

- Removed the malicious email from the recipient's mailbox.
- Isolated Dylan's Windows 10 workstation (`172.16.17.216`) through EDR.

![Endpoint containment](evidence/10-endpoint-containment.png)

### Recommendations

- Escalate to Tier 2 for further endpoint forensic analysis.
- Assess potential credential and sensitive data exposure.
- Hunt for related activity across other endpoints.

## 5. Analyst Report

### Alert Summary

A critical phishing alert was triggered involving a fake Windows 11 Pro upgrade email delivered to Dylan at `dylan@letsdefend.io` from `update[@]windows-update[.]site`. The email contained suspicious hyperlinks and instructions consistent with ClickFix social engineering.

### Investigation Findings

- Email analysis identified Microsoft impersonation, urgency-based social engineering, and suspicious command execution instructions.
- VirusTotal reported 9/93 malicious detections for the phishing URL.
- Proxy logs confirmed that Dylan's workstation (172.16.17.216) accessed `windows-update[.]site` on March 13, 2025, at 23:26, receiving an HTTP 200 OK response.
- EDR telemetry identified Explorer initiating an obfuscated PowerShell command at 23:26:19, followed by MSHTA execution (PID 7284) at 23:26:20.
- Firewall telemetry correlated the MSHTA process with an allowed outbound HTTPS GET request to 172.67.139.19, targeting `maloy.mp4` hosted on `overcoatpassably[.]shop`.

### Containment Actions

- Removed the malicious email from the recipient's mailbox.
- Successfully isolated Dylan's workstation through EDR.

### Impact Assessment

Suspicious command execution and attempted remote resource retrieval were confirmed.

### Final Verdict

- Classification: True Positive
- Severity: Critical
- Containment: Completed
- Recommendation: Escalate to Tier 2 for further endpoint forensic analysis and assessment of potential credential or data exposure.

## 6. Resolution

| Field | Result |
| --- | --- |
| Classification | True Positive |
| Final Severity | Critical |
| Containment Status | Completed |
| Ticket Status | Closed |
| Success Rate | 100% |

![Ticket resolution](evidence/11-ticket-resolution.png)

---

*This investigation was conducted in a simulated Hack The Box SOC Range environment.*
