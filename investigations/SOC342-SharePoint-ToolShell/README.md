# SOC342 — CVE-2025-53770 SharePoint ToolShell Auth Bypass and RCE

![Initial alert](evidence/01-initial-alert.png)

## Investigation Summary

A critical web attack alert identified a suspicious HTTP POST request targeting an internal SharePoint server. Threat intelligence and proxy log analysis supported the suspected ToolShell exploitation. Endpoint telemetry revealed encoded PowerShell execution under the SharePoint IIS application pool identity, followed by suspicious compiler and command interpreter activity. Static analysis identified a payload designed to retrieve ASP.NET cryptographic machine keys. The endpoint was isolated, Tier 2 escalation was selected, and the alert was closed as a True Positive with a 100% simulation success rate.

## 1. Initial Triage

The alert identified an unauthenticated POST request originating from the external IP address `107.191.58[.]76` and targeting SharePoint01 (`172.16.20.17`). The request targeted ToolPane.aspx with a suspicious referer and a declared content length of 7,699 bytes. The device action was **Allowed**.

Investigation priorities were source IP enrichment, HTTP traffic validation, endpoint execution analysis and assessment of potential compromise.

## 2. Investigation and Findings

### 2.1 Threat Intelligence

The source IP was investigated using Shodan to establish its network ownership. The results associated the IP with Vultr cloud hosting infrastructure, operated by The Constant Company, LLC (AS20473), in Los Angeles, California.

Although Microsoft-related hostnames appeared in the Shodan results, these associations did not establish Microsoft ownership or attacker attribution. The IP allocation type remained undetermined.

![Source IP ownership](evidence/02-ip-ownership-shodan.png)

VirusTotal was used to assess the source IP's reputation. Nine of 92 security vendors flagged the address as malicious. This supported further investigation but did not independently prove successful exploitation. The reputation result was collected during the investigation, after the simulated incident date.

![Source IP reputation](evidence/03-ip-reputation-virustotal.png)

### 2.2 HTTP Traffic Analysis

Log Management was queried using the external source IP to validate the alert. Proxy telemetry identified an inbound HTTPS POST request to SharePoint01 on July 22, 2025, at 13:07.

| HTTP Field | Observed Value |
| --- | --- |
| Source IP | `107.191.58[.]76` |
| Destination IP | `172.16.20.17` |
| Destination Port | 443 |
| Request Method | POST |
| Request Endpoint | `/_layouts/15/ToolPane.aspx` |
| Referer | `/_layouts/SignOut.aspx` |
| Content-Type | `application/x-www-form-urlencoded` |
| Content-Length | 7699 |

The targeted SharePoint endpoint, unusual referer and request characteristics were consistent with the suspected ToolShell exploitation. No additional related network activity was identified in the available proxy logs. The request body and HTTP response status were not available for independent verification.

![Proxy log analysis](evidence/04-proxy-log-analysis.png)

The traffic was classified as malicious and the attack type was recorded as **Other**, reflecting the underlying vulnerability exploitation rather than direct command injection. A review of available email correspondence found no evidence of an authorized penetration test.

### 2.3 Endpoint Investigation

Endpoint Security was used to examine process activity on SharePoint01 around the time of the suspicious request.

At 13:07:11, telemetry associated the IIS worker process, `w3wp.exe` (PID 4560), with an encoded PowerShell command under the `IIS APPPOOL\SharePoint - 80` identity. This execution context and proximity to the suspicious HTTP request provided strong evidence of potential remote code execution.

![Initial encoded PowerShell activity](evidence/05-initial-powershell-execution.png)

### 2.4 Encoded Payload Analysis

The Base64 content was extracted from the command line and decoded using CyberChef without executing the payload.

Static analysis revealed ASP.NET server-side C# content designed to access cryptographic machine key configuration through .NET reflection. The referenced properties included validation and decryption keys, associated algorithms and compatibility settings. The code was designed to return this information in an HTTP response.

![Decoded payload analysis](evidence/06-decoded-payload-analysis.png)

The decoded content indicated a potential objective of obtaining sensitive cryptographic material. It was not conventional PowerShell source as displayed, and the available evidence did not establish how the ASP.NET content was deployed or whether it executed successfully.

### 2.5 Process and Command-Line Correlation

Further review of process telemetry and Terminal History identified suspicious activity under the SharePoint application pool identity.

| Time (July 22, 2025) | Observed Activity |
| --- | --- |
| 13:07 | Suspicious inbound HTTPS POST request |
| 13:07:11 | IIS worker process associated with an encoded PowerShell command |
| 13:07:24 | PowerShell (PID 9876) recorded with the IIS worker process as its parent |
| 13:07:27 | C# compiler (PID 9901) recorded with PowerShell as its parent |
| 13:07:29 | CMD activity containing server-side code in the recorded command line |
| 13:07:34 | PowerShell command referencing ASP.NET machine key configuration |

The recorded parent-process names supported the following process relationship:

```text
w3wp.exe
└── powershell.exe
    └── csc.exe
        └── cmd.exe
```

![Process chain analysis](evidence/07-process-chain-analysis.png)

The compiler command referenced `C:\Windows\Temp\payload.cs` as its input and `C:\Windows\Temp\payload.exe` as its intended output. File existence, successful compilation, and executable launch were not independently established. The process relationships were correlated by recorded parent names and timestamps; exact parent PID linkage was not available in every event.

The combined network and endpoint findings supported a successful exploitation assessment with high confidence. Successful key theft, web shell deployment, persistence and data exfiltration remained unverified.

**Timestamp note:** The alert displayed 10:07, while the proxy and endpoint telemetry displayed 13:07. The timeline uses the telemetry timestamps as recorded; the reason for the difference was not established.

## 3. Indicators of Compromise

| Type | Indicator | Context |
| --- | --- | --- |
| External IP address | `107.191.58[.]76` | Source of suspicious SharePoint traffic; flagged by VirusTotal |
| HTTP request path | `/_layouts/15/ToolPane.aspx` | Targeted SharePoint endpoint in the suspicious request |
| HTTP referer | `/_layouts/SignOut.aspx` | Observed referer associated with the request |
| File path | `C:\Windows\Temp\payload.cs` | Source file referenced by the compiler command |
| File path | `C:\Windows\Temp\payload.exe` | Intended compiler output; creation unverified |

The request path and referer are contextual indicators, not inherently malicious in isolation. The internal IP `172.16.20.17` identifies the affected asset, not malicious infrastructure. External IP indicators are defanged to reduce accidental access.

## 4. Incident Response

### Actions Taken

- Isolated SharePoint01 (`172.16.20.17`), a Windows Server 2019 endpoint, through Endpoint Security.
- Selected Tier 2 escalation for advanced forensic investigation.

![Endpoint containment](evidence/08-endpoint-containment.png)

### Recommendations

- Preserve and examine endpoint evidence to verify suspicious file creation, execution and persistence.
- Assess potential exposure of ASP.NET machine keys and credentials.
- Verify SharePoint patch status and coordinate appropriate remediation, including key rotation as warranted.
- Hunt for related indicators across other servers and endpoints.

Containment was completed; eradication and recovery were not verified.

## 5. Analyst Report

### Alert Summary

A critical alert was triggered on July 22, 2025, involving suspected exploitation of the SharePoint ToolShell vulnerability (CVE-2025-53770), targeting the internal server SharePoint01 (172.16.20.17). The alert identified an unauthenticated HTTP POST request originating from `107.191.58[.]76`, targeting ToolPane.aspx with a large request body and suspicious referer.

### Investigation Findings

- IP intelligence analysis associated the source IP with Vultr cloud hosting infrastructure, operated by The Constant Company, LLC (AS20473).
- VirusTotal reported 9/92 malicious detections for the source IP.
- Proxy logs identified an inbound HTTPS POST request targeting ToolPane.aspx with a suspicious referer and a content length of 7,699 bytes.
- Endpoint telemetry associated the IIS worker process with encoded PowerShell activity at 13:07:11 under the SharePoint application pool identity.
- Subsequent endpoint activity included PowerShell, C# compiler and CMD execution.
- Static analysis using CyberChef identified ASP.NET code designed to retrieve sensitive cryptographic machine key configuration.
- No evidence of authorized penetration testing was identified in the available email correspondence.

### Containment Actions

- Successfully isolated SharePoint01 through Endpoint Security.

### Impact Assessment

Correlated network and endpoint telemetry provided strong evidence of successful remote code execution. Subsequent activity indicated attempted payload compilation and potential exposure of ASP.NET cryptographic machine keys. Successful key theft, persistence and data exfiltration remain unverified.

### Final Verdict

- Classification: True Positive
- Severity: Critical
- Attack Status: Successful exploitation (high confidence)
- Containment: Completed
- Tier 2 Escalation: Yes
- Recommendation: Conduct advanced endpoint forensic analysis, verify malicious file creation and execution, assess potential cryptographic key exposure and determine the full scope of compromise.

## 6. Resolution

| Field | Result |
| --- | --- |
| Classification | True Positive |
| Final Severity | Critical |
| Containment Status | Completed |
| Ticket Status | Closed |
| Score | 30 |
| Success Rate | 100% |
| Investigation Time | 1 h 54 min |

![Ticket resolution](evidence/09-ticket-resolution.png)

## Playbook

[Web Attack Response Playbook](./playbook.md)

---

*This investigation was conducted in a simulated Hack The Box SOC Range environment.*
