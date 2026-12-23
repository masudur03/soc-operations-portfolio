# SOC342 — Web Attack Response Playbook

*Summary of the Hack The Box SOC Range playbook provided for this simulated alert.*

## 1. Understand the Alert

- Review the detection rule, alert trigger and severity.
- Identify the affected system, communicating IP addresses and protocol.

## 2. Collect Data

- Determine source and destination ownership.
- Enrich external IP addresses with hosting and reputation information.
- Identify the affected internal asset and relevant endpoint details.

## 3. Examine HTTP Traffic

- Review the request method, URI, headers and available request body.
- Assess suspicious request characteristics against known web attack patterns.

## 4. Determine Whether Traffic Is Malicious

- Correlate network telemetry with threat intelligence.
- Determine whether the traffic represents malicious activity.

## 5. Identify the Attack Type

- Classify the underlying exploitation mechanism rather than its subsequent effects.
- Distinguish insecure deserialization from direct command injection and other web attack categories.

## 6. Verify Whether Testing Was Planned

- Review available correspondence for authorized penetration testing or security assessments.
- Check whether the source is associated with an approved attack simulation.

## 7. Determine Traffic Direction

- Identify whether the traffic originated from an external or internal network.

## 8. Assess Attack Success

- Examine endpoint process telemetry and terminal history.
- Correlate suspicious command execution with the initial HTTP request.
- Distinguish successful exploitation from unverified post-exploitation objectives.

## 9. Containment

- Identify the affected endpoint and isolate it through Endpoint Security.

## 10. Collect Artifacts

- Record relevant malicious indicators and supporting forensic artifacts.

## 11. Determine Escalation Requirements

- Assess incident impact and remaining investigative gaps.
- Determine whether advanced forensic analysis and Tier 2 escalation are necessary.

## 12. Analyst Notes and Alert Closure

- Document investigation findings, containment actions and the final classification.
- Submit and close the investigation.

[Return to investigation report](./README.md)
