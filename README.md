# AWS Honeytoken Tripwire – Automated Cloud Detection & Response

CloudTrail • EventBridge • Lambda • EC2 • IAM • Slack

---

## Overview

This project demonstrates a cloud-native detection and automated response workflow in AWS.

A decoy IAM credential (honeytoken) is intentionally planted inside a realistic EC2 honeypot environment.
If the credential is used:

1. CloudTrail logs the API activity
2. EventBridge detects the activity
3. Lambda is triggered automatically
4. A Slack alert is sent
5. The EC2 honeypot is quarantined by swapping its security group

This simulates a real-world detection → alerting → containment pipeline.

---

## Problem Statement

Stolen AWS credentials remain one of the most common cloud attack vectors.

Organizations need:

* Reliable logging of API activity
* Event-based detection mechanisms
* Automated containment workflows
* Immediate notification to responders

This project implements all four using native AWS services.

---

## Architecture

See: `architecture/architecture-diagram.png`

High-level flow:

1. A simulated attacker uses the leaked IAM access keys.
2. The API call is logged by CloudTrail.
3. EventBridge matches a rule for activity from the honeytoken identity.
4. Lambda executes automatically.
5. Lambda:

   * Sends a Slack alert
   * Replaces the EC2 instance’s security group with a quarantine SG
   * Tags the instance as compromised

---

## Components

### 1. EC2 Honeypot

* Amazon Linux / Ubuntu
* Nginx installed
* Fake “internal admin portal”
* Realistic attacker-attractive directories:

  * `config/.env`
  * `backup/`
  * `assets/`
  * `uploads/`

The `.env` file contains planted honeytoken credentials.

---

### 2. IAM Honeytoken User

User: `honeypot-token`

* No policies attached
* Access keys generated
* Credentials planted inside `.env` file

The credential exists only to act as a tripwire.

---

### 3. CloudTrail

* Logging enabled
* Multi-region trail
* Captures AWS API activity

CloudTrail provides the audit log required for detection.

---

### 4. EventBridge Rule

Event Pattern:

```json
{
  "source": ["aws.sts"],
  "detail-type": ["AWS API Call via CloudTrail"],
  "detail": {
    "eventSource": ["sts.amazonaws.com"],
    "eventName": ["GetCallerIdentity"],
    "userIdentity": {
      "userName": ["honeypot-token"]
    }
  }
}
```

When matched, it invokes the Lambda function.

---

### 5. Lambda – Automated Response

Function: `honeypot_isolate_on_honeytoken`

Environment Variables:

* `SLACK_WEBHOOK_URL`
* `QUARANTINE_SG_ID`
* `HONEYPOT_INSTANCE_ID`

Lambda Actions:

* Sends Slack alert via webhook
* Calls `ModifyInstanceAttribute` to replace the EC2 security group
* Tags instance as compromised

Required Permissions:

* `ec2:DescribeInstances`
* `ec2:ModifyInstanceAttribute`
* `ec2:CreateTags`
* `AWSLambdaBasicExecutionRole`

---

### 6. Quarantine Security Group

Security Group: `sg-quarantine-honeypot`

* No inbound rules
* No outbound rules

When attached, the EC2 instance becomes fully isolated.

---

### 7. Slack Integration

Incoming webhook configured in Slack.

Lambda posts:

* Compromised user
* Event details
* Instance isolated

This simulates real SOC alerting workflow.

---

## End-to-End Test Procedure

On local machine:

```bash
export AWS_ACCESS_KEY_ID=<honeytoken-key>
export AWS_SECRET_ACCESS_KEY=<honeytoken-secret>
export AWS_DEFAULT_REGION=us-east-2

aws sts get-caller-identity
```

Expected result:

* CloudTrail logs the event
* EventBridge rule matches
* Lambda executes
* Slack alert received
* EC2 security group swapped to quarantine SG

---

## Debugging & Validation

If detection fails:

1. Check CloudTrail Event History
2. Verify EventBridge rule invocation metrics
3. Review Lambda CloudWatch logs
4. Confirm security group replacement

Common issues:

* Region mismatch
* Event pattern mismatch
* Missing Lambda permissions
* Incorrect environment variables

---

## Security Considerations

* Honeytoken credentials are not stored in this repository.
* All secrets are redacted.
* Slack webhook URL is not exposed.
* IAM keys are rotated or deleted after testing.

---

## Lessons Learned

* Even minimal IAM identities can be used as detection tripwires.
* EventBridge provides powerful event-driven security automation.
* Detection without containment is incomplete.
* Automated response significantly reduces time-to-containment.
* Region consistency is critical when building cloud detection systems.

---

## Possible Future Improvements

* Detect additional API calls (CreateUser, AttachPolicy, etc.)
* Integrate GuardDuty findings
* Automatically deactivate honeytoken keys upon detection
* Store alert artifacts in S3 for auditing
* Extend to multi-instance containment

---

## Skills Demonstrated

* AWS IAM threat modeling
* CloudTrail log analysis
* Event-driven detection engineering
* Serverless security automation (Lambda)
* Incident response containment techniques
* Slack webhook integration
* Infrastructure debugging and validation

---

## Repository Structure

```
aws-honeytoken-tripwire/
│
├── README.md
├── architecture/
│   └── architecture-diagram.png
├── lambda/
│   └── isolate_on_honeytoken.py
├── eventbridge/
│   └── event-pattern.json
├── screenshots/
│   ├── slack-alert.png
│   ├── lambda-success.png
│   └── cloudtrail-event.png
```

---

## Conclusion

This project demonstrates a practical implementation of cloud-native detection and automated containment using core AWS services.

It models a simplified but realistic security operations workflow:

Logging → Detection → Alerting → Isolation

