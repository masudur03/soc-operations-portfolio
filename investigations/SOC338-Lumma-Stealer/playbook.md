# SOC338 — Phishing Response Playbook

*Summary of the Hack The Box SOC Range playbook provided for this simulated alert.*

## 1. Parse Email

- Identify the email timestamp.
- Identify the sending SMTP IP address.
- Identify the sender and recipient.
- Examine the email content.
- Identify attachments and embedded URLs.

## 2. Analyze URLs and Attachments

- Assess suspicious URLs and attachments using threat intelligence or sandbox tools.
- Determine whether the content is malicious.

## 3. Verify Email Delivery

- Determine whether the email was delivered using the alert's device action.

## 4. Email Remediation

- Remove the malicious email from the recipient's mailbox.

## 5. Investigate User Interaction

- Examine logs for access to malicious URLs or associated infrastructure.

## 6. Endpoint Containment

- Identify and isolate the affected endpoint through EDR.

## 7. Collect Artifacts

- Record relevant indicators of compromise.

## 8. Analyst Notes

- Document investigation findings and response actions.

## 9. Alert Closure

- Determine the final alert classification.
- Submit and close the investigation.

[Return to investigation report](./README.md)
