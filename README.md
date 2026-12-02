# Capstone (Week 8): Event-Driven Auto-Remediation & Observability on AWS

When AWS Config finds a security group that lets the world in on SSH (port 22 from `0.0.0.0/0`), the system detects it, records it, streams it and fixes it automatically, then notifies the team. Nobody has to step in.

| | |
|---|---|
| Region | `us-east-1` |
| Services | AWS Config, EventBridge, SQS, Kinesis Data Streams, Lambda, Step Functions, Systems Manager Automation, SNS, CloudWatch, X-Ray |
| Deploy | `ALERT_EMAIL=you@example.com ./scripts/deploy.sh` (AWS CloudShell) |
| Test | `./scripts/test.sh`, then `python3 scripts/consume.py` |
| Teardown | `./scripts/teardown.sh` |

---

## 1. Architecture

```mermaid
flowchart LR
    SG[(Security group<br/>22 open to 0.0.0.0/0)] -- configuration change --> CFG[AWS Config<br/>rule: restricted-ssh<br/>INCOMING_SSH_DISABLED]
    CFG -- "Config Rules Compliance Change<br/>(NON_COMPLIANT)" --> EB{{EventBridge rule<br/>ConfigNonCompliantRule}}

    subgraph Fan-out [Fan-out: three independent consumers]
      EB -- target 1 --> SFN[Step Functions<br/>CapstoneAutoRemediation]
      EB -- target 2 --> SQS[[SQS<br/>capstone-audit-queue<br/>audit trail]]
      EB -- target 3 --> KDS[[Kinesis<br/>capstone-event-stream<br/>real-time stream]]
    end
    EB -. failed deliveries .-> DLQ[[SQS DLQ<br/>capstone-eventbridge-dlq]]

    SFN --> L[Lambda<br/>CapstoneEvaluator]
    L --> C{remediate?}
    C -- yes --> SSM[SSM Automation<br/>AWS-DisableIncomingSSHOnPort22]
    SSM -- revoke 22/0.0.0.0/0 --> SG
    SSM --> OK[SNS: REMEDIATED]
    C -- invalid / error --> FAIL[SNS: FAILED → Fail state]
    OK & FAIL --> SNS[(SNS capstone-alerts → email)]

    L -. logs/traces .-> CW[CloudWatch Logs + X-Ray]
    SFN -. metrics/traces .-> CWA[CloudWatch alarms<br/>ExecutionsFailed / Lambda Errors] --> SNS
    SQS --> AUD[consumer: consume.py]
    KDS --> STR[consumer: consume.py]
```

### How the pieces talk to each other

**Producers and consumers are separate.** AWS Config produces events and knows nothing about the systems that use them. EventBridge is the only connection point. Any of the three targets can be added, removed or broken without affecting the other two. This is loose coupling through fan-out.

**Each target has its own job:**

| Target | Why it's there |
|---|---|
| **Step Functions** | Takes action: evaluates the event, remediates, then notifies. |
| **SQS** (`capstone-audit-queue`) | A durable audit trail. Messages are kept until they're consumed. The queue has its own redrive DLQ after 5 failed receives. |
| **Kinesis** (`capstone-event-stream`) | An ordered, replayable stream for analytics or SIEM consumers. The partition key is `$.detail.resourceId`, so all events for one security group stay in order. |

**Fault tolerance:**
- Every EventBridge target has a retry policy (10 attempts, up to 1 hour) and the shared dead-letter queue `capstone-eventbridge-dlq`.
- In Step Functions, the Lambda task retries transient errors with exponential backoff.
- Every task has a `Catch` that leads to `NotifyFailure` and then a `Fail` state. A failure is never silent.

**Narrow event pattern.** The rule only matches `ComplianceChangeNotification` events where `configRuleName = restricted-ssh` and `complianceType = NON_COMPLIANT`. Compliant results and other rules don't trigger anything.

```json
{
  "source": ["aws.config"],
  "detail-type": ["Config Rules Compliance Change"],
  "detail": {
    "messageType": ["ComplianceChangeNotification"],
    "configRuleName": ["restricted-ssh"],
    "newEvaluationResult": {"complianceType": ["NON_COMPLIANT"]}
  }
}
```

---

## 2. Implementation, step by step

All of this is in [`scripts/deploy.sh`](scripts/deploy.sh). The script is safe to re-run.

| # | Step | What it creates |
|---|---|---|
| 1 | **AWS Config** | Uses the service-linked role. Delivers to the S3 bucket `capstone-config-bucket-<acct>` (public access blocked, TLS-only bucket policy). Records **only** `AWS::EC2::SecurityGroup` and `AWS::S3::Bucket`, which keeps Config cost down to cents. |
| 2 | **Config rule** | `restricted-ssh` (AWS managed rule `INCOMING_SSH_DISABLED`), scoped to security groups. It's change-triggered, so it re-evaluates whenever a security group changes. |
| 3 | **SNS** | Topic `capstone-alerts` with an email subscription. The topic policy only lets EventBridge and CloudWatch from this account publish. |
| 4 | **SQS** | `capstone-audit-queue` (redrive to DLQ) and `capstone-eventbridge-dlq` (14-day retention). Each queue policy only accepts messages from `ConfigNonCompliantRule`, enforced through `aws:SourceArn`. |
| 5 | **Kinesis** | `capstone-event-stream`, 1 provisioned shard. |
| 6 | **IAM** | Four least-privilege roles (see the table below). |
| 7 | **Lambda** | `CapstoneEvaluator` (Python 3.12) with **X-Ray active tracing**. |
| 8 | **Step Functions** | `CapstoneAutoRemediation` with **X-Ray tracing**. |
| 9 | **EventBridge** | `ConfigNonCompliantRule` with 3 targets, each with a retry policy and the DLQ. |
| 10 | **CloudWatch** | Alarms `capstone-remediation-failed` (`AWS/States ExecutionsFailed ≥ 1`) and `capstone-evaluator-errors` (`AWS/Lambda Errors ≥ 1`), both sending to SNS. |

### IAM, least privilege

| Role | Trusted by | Can do |
|---|---|---|
| `capstone-lambda-role` | Lambda | Write CloudWatch Logs (`AWSLambdaBasicExecutionRole`) and X-Ray segments. **Nothing else.** The evaluator only reads its input. |
| `capstone-stepfunctions-role` | Step Functions | Invoke **only** `CapstoneEvaluator`. Start **only** the `AWS-DisableIncomingSSHOnPort22` automation and read its status. `iam:PassRole` **only** for the SSM role, and only to `ssm.amazonaws.com`. Publish **only** to `capstone-alerts`. X-Ray. |
| `capstone-ssm-automation-role` | SSM | `ec2:DescribeSecurityGroups*` and `ec2:RevokeSecurityGroupIngress`. It can't add rules. |
| `capstone-eventbridge-role` | EventBridge | `states:StartExecution` on the one state machine, and `kinesis:PutRecord(s)` on the one stream. |

### Lambda: [`lambda/lambda.py`](lambda/lambda.py)

The function parses the Config event and logs a structured result to CloudWatch. It returns `remediate: true` only for a NON_COMPLIANT security group.

A malformed event returns `INVALID_EVENT` instead of throwing, so the function never crashes. The workflow then sends that case to its failure branch.

### Step Functions: [`stepfunctions/state-machine.json`](stepfunctions/state-machine.json)

```
Evaluate (Lambda, retry x3)
  └─▶ NeedsRemediation (Choice)
        ├─ remediate=true   ─▶ Remediate (ssm:StartAutomationExecution)
        │                        └─▶ WaitForAutomation ⇄ CheckAutomation (poll until Success/Failed)
        │                              ├─ Success ─▶ NotifySuccess (SNS) ─▶ RemediationSucceeded ✔
        │                              └─ other   ─▶ NotifyFailure (SNS) ─▶ RemediationFailed ✘
        ├─ INVALID_EVENT    ─▶ NotifyFailure ─▶ RemediationFailed ✘
        └─ default          ─▶ NoActionNeeded ✔
Any task error ─(Catch)─▶ NotifyFailure ─▶ RemediationFailed ✘
```

The workflow doesn't stop once the automation has *started*. It keeps polling until SSM reports `Success`, so a `SUCCEEDED` execution means the security group really was fixed.

### Remediation logic

SSM Automation runs the AWS-owned runbook `AWS-DisableIncomingSSHOnPort22` against the security group ID taken from the event. The runbook revokes only the ingress rules that allow port 22 from `0.0.0.0/0` or `::/0`. Every other rule on the group stays as it was.

Because the rule is change-triggered, Config re-evaluates the group after the change and marks it `COMPLIANT` again. That closes the loop.

---

## 3. Test and results

```bash
./scripts/test.sh          # creates capstone-test-open-ssh, opens 22 to the world, waits for the fix
python3 scripts/consume.py # reads the SQS audit trail + the Kinesis stream and checks DLQ depth
```

| Screenshot | Shows |
|---|---|
| [`01-sg-ssh-open-to-world.png`](docs/screenshots/01-sg-ssh-open-to-world.png) | Test security group `capstone-test-open-ssh` with 22/tcp open to `0.0.0.0/0`, and the test waiting for Config |
| [`02a-config-rule-restricted-ssh.jpg`](docs/screenshots/02a-config-rule-restricted-ssh.jpg) | The `restricted-ssh` managed rule in the AWS Config console |
| [`02b-config-resource-timeline.jpg`](docs/screenshots/02b-config-resource-timeline.jpg) | Config resource timeline for the security group: configuration changes recorded as the rule was opened and then revoked |
| [`02c-config-rule-compliant-after-remediation.jpg`](docs/screenshots/02c-config-rule-compliant-after-remediation.jpg) | Rule dashboard after the fix: detective compliance **Compliant**, no non-compliant resources left |
| [`03-stepfunctions-execution-succeeded.png`](docs/screenshots/03-stepfunctions-execution-succeeded.png) | Execution graph, all green: Evaluate → NeedsRemediation → Remediate → WaitForAutomation ⇄ CheckAutomation → NotifySuccess → RemediationSucceeded |
| [`03b-execution-details-xray-link.jpg`](docs/screenshots/03b-execution-details-xray-link.jpg) | Execution details: 11.2 s duration, 10 state transitions, linked X-Ray trace |
| [`04-cloudwatch-logs-and-xray-traces.jpg`](docs/screenshots/04-cloudwatch-logs-and-xray-traces.jpg) | CloudWatch Logs for `CapstoneEvaluator` (event received → `NON_COMPLIANT_RESOURCE_DETECTED`, `remediate: true`), and X-Ray trace summaries covering Step Functions, Lambda, SSM and SNS |
| [`05-sg-remediated.jpg`](docs/screenshots/05-sg-remediated.jpg) | Execution history: two FAILED runs (IAM bugs, see below), then **SUCCEEDED**. The security group's ingress is now `[]`. |
| [`06-failure-path-first-run.jpg`](docs/screenshots/06-failure-path-first-run.jpg) | The failure path in action: the IAM denial was caught → NotifyFailure (SNS) → `RemediationFailed` |
| [`07-sqs-kinesis-consumers-and-alarm.jpg`](docs/screenshots/07-sqs-kinesis-consumers-and-alarm.jpg) | SQS consumer and Kinesis consumer read the same Config events (partition key = security group ID). EventBridge DLQ = 0. Alarm history shows the alarm going to ALARM by itself during the failed runs, then a forced test → SNS. |

**Fixing real bugs found by the failure path:** the first two runs failed, and the workflow handled both correctly.
1. The first run failed at `Remediate` with `ssm:StartAutomationExecution ... arn:aws:ssm:us-east-1::document/AWS-DisableIncomingSSHOnPort22`. AWS-owned runbooks are authorised against the *document* ARN, which has no account ID. My policy only listed the `automation-definition` ARN.
2. The workflow caught the error, sent the FAILED alert and stopped in `RemediationFailed`, exactly as designed.
3. I added the document ARN to `stepfunctions-policy.json`.
4. The second run failed on the same action, against `automation-execution/*`. `StartAutomationExecution` authorises *three* resources: the document, the automation definition and the new execution.
5. I added that resource too, reset the security group (`scripts/retest.sh`) and ran the test again. The third run **SUCCEEDED** in 11 seconds.

Each failure sent an SNS FAILED alert, and the `capstone-remediation-failed` alarm went into ALARM by itself.

---

## 4. Monitoring and tracing

**CloudWatch Logs.** `/aws/lambda/CapstoneEvaluator` logs both the raw event and the decision. Step Functions keeps the full execution history for each run.

**Metrics and alarms.** Two alarms watch the pipeline:
- `AWS/States ExecutionsFailed` sends a page when remediation fails.
- `AWS/Lambda Errors` sends a page when the evaluator throws.

I tested both by forcing the alarm state (`aws cloudwatch set-alarm-state`), which sent an SNS email.

**X-Ray.** Active tracing is on for the Lambda and the state machine. The X-Ray trace map follows one non-compliant event from Step Functions through the Lambda invocation to the SDK calls to SSM and SNS.

---

## 5. Design notes

**Why EventBridge rather than wiring Config to Lambda directly:**
- Config doesn't need to know who consumes its events.
- New consumers (a SIEM, a ticketing system) can be added as targets without touching producers.
- Retries and DLQs are handled by the platform.

**Why Step Functions rather than one big Lambda:**
- Remediation takes several steps and has to wait while SSM runs.
- Step Functions gives retries, error branches, a visual audit history for every incident, and no idle compute while waiting.

**Why SSM Automation:**
- The fix is an AWS-maintained runbook, not custom code.
- It runs with its own narrowly scoped role.
- It's recorded in SSM's own audit history.

**Why both SQS and Kinesis:**
- SQS is a work queue: each message is consumed once, and failures go to a DLQ.
- Kinesis is an ordered, replayable log that many consumers can read independently.

**Cost:**
- Config only records 2 resource types.
- Kinesis is 1 shard, and everything is torn down after the demo.
- Expected cost is well under $0.50.

---

## 6. Teardown

```bash
./scripts/teardown.sh   # removes the rule, targets, state machine, Lambda, queues, stream, alarms, roles, test SG, Config, topic
```
