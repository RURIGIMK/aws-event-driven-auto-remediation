#!/usr/bin/env bash
# Week 8 capstone - Event-Driven Auto-Remediation & Observability.
# Idempotent-ish deploy of every component with the AWS CLI. Run from AWS CloudShell:
#   ALERT_EMAIL=you@example.com ./scripts/deploy.sh
set -euo pipefail

REGION="${AWS_REGION:-us-east-1}"
export AWS_DEFAULT_REGION="$REGION"
ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
ALERT_EMAIL="${ALERT_EMAIL:-rigzinnit@gmail.com}"
CONFIG_BUCKET="capstone-config-bucket-${ACCOUNT_ID}"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"

render() { sed -e "s/\${REGION}/${REGION}/g" -e "s/\${ACCOUNT_ID}/${ACCOUNT_ID}/g" "$1"; }
log() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

TOPIC_ARN="arn:aws:sns:${REGION}:${ACCOUNT_ID}:capstone-alerts"
SM_ARN="arn:aws:states:${REGION}:${ACCOUNT_ID}:stateMachine:CapstoneAutoRemediation"
QUEUE_NAME="capstone-audit-queue"
DLQ_NAME="capstone-eventbridge-dlq"
STREAM_NAME="capstone-event-stream"
RULE_NAME="ConfigNonCompliantRule"
RULE_ARN="arn:aws:events:${REGION}:${ACCOUNT_ID}:rule/${RULE_NAME}"

############################################################################
log "Step 1 - AWS Config recorder + delivery channel"
aws iam create-service-linked-role --aws-service-name config.amazonaws.com >/dev/null 2>&1 || true
CONFIG_ROLE_ARN="arn:aws:iam::${ACCOUNT_ID}:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig"

aws s3api head-bucket --bucket "$CONFIG_BUCKET" 2>/dev/null || aws s3api create-bucket --bucket "$CONFIG_BUCKET" >/dev/null
aws s3api put-public-access-block --bucket "$CONFIG_BUCKET" \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
render "$ROOT_DIR/policies/config-bucket-policy.json" | sed "s/\${BUCKET}/${CONFIG_BUCKET}/g" > "$TMP/cfg-bucket.json"
aws s3api put-bucket-policy --bucket "$CONFIG_BUCKET" --policy "file://$TMP/cfg-bucket.json"

EXISTING_RECORDER="$(aws configservice describe-configuration-recorders --query 'ConfigurationRecorders[0].name' --output text)"
RECORDER_NAME="${EXISTING_RECORDER/None/default}"
# Record only the resource types the capstones evaluate (keeps Config cost at cents).
aws configservice put-configuration-recorder --configuration-recorder "name=${RECORDER_NAME},roleARN=${CONFIG_ROLE_ARN}" \
  --recording-group '{"allSupported":false,"includeGlobalResourceTypes":false,"resourceTypes":["AWS::EC2::SecurityGroup","AWS::S3::Bucket"],"recordingStrategy":{"useOnly":"INCLUSION_BY_RESOURCE_TYPES"}}'
aws configservice put-delivery-channel --delivery-channel "name=default,s3BucketName=${CONFIG_BUCKET}"
aws configservice start-configuration-recorder --configuration-recorder-name "$RECORDER_NAME"

############################################################################
log "Step 2 - Config managed rule restricted-ssh (INCOMING_SSH_DISABLED)"
aws configservice put-config-rule --config-rule '{
  "ConfigRuleName": "restricted-ssh",
  "Description": "Security groups must not allow SSH (22) from 0.0.0.0/0",
  "Scope": {"ComplianceResourceTypes": ["AWS::EC2::SecurityGroup"], "TagKey": "capstone-scope", "TagValue": "week8"},
  "Source": {"Owner": "AWS", "SourceIdentifier": "INCOMING_SSH_DISABLED"}
}'

############################################################################
log "Step 3 - SNS topic (notifications)"
aws sns create-topic --name capstone-alerts >/dev/null
aws sns set-topic-attributes --topic-arn "$TOPIC_ARN" --attribute-name Policy \
  --attribute-value "$(render "$ROOT_DIR/policies/sns-topic-policy.json")"
if ! aws sns list-subscriptions-by-topic --topic-arn "$TOPIC_ARN" --query "Subscriptions[?Endpoint=='${ALERT_EMAIL}']" --output text | grep -q .; then
  aws sns subscribe --topic-arn "$TOPIC_ARN" --protocol email --notification-endpoint "$ALERT_EMAIL" >/dev/null
  echo "Confirmation email sent to ${ALERT_EMAIL}"
fi

############################################################################
log "Step 4 - SQS audit queue + DLQ"
DLQ_URL="$(aws sqs create-queue --queue-name "$DLQ_NAME" --attributes MessageRetentionPeriod=1209600 --query QueueUrl --output text)"
DLQ_ARN="arn:aws:sqs:${REGION}:${ACCOUNT_ID}:${DLQ_NAME}"
QUEUE_URL="$(aws sqs create-queue --queue-name "$QUEUE_NAME" --query QueueUrl --output text)"
QUEUE_ARN="arn:aws:sqs:${REGION}:${ACCOUNT_ID}:${QUEUE_NAME}"
aws sqs set-queue-attributes --queue-url "$QUEUE_URL" --attributes \
  "{\"RedrivePolicy\":\"{\\\"deadLetterTargetArn\\\":\\\"${DLQ_ARN}\\\",\\\"maxReceiveCount\\\":\\\"5\\\"}\"}"
for Q in "$QUEUE_NAME" "$DLQ_NAME"; do
  URL="$(aws sqs get-queue-url --queue-name "$Q" --query QueueUrl --output text)"
  POLICY="$(render "$ROOT_DIR/policies/sqs-queue-policy.json" | sed "s/\${QUEUE}/${Q}/g" | python3 -c 'import json,sys;print(json.dumps(json.load(sys.stdin)))')"
  aws sqs set-queue-attributes --queue-url "$URL" --attributes "$(python3 -c 'import json,sys;print(json.dumps({"Policy":sys.argv[1]}))' "$POLICY")"
done

############################################################################
log "Step 5 - Kinesis stream (1 shard)"
aws kinesis describe-stream-summary --stream-name "$STREAM_NAME" >/dev/null 2>&1 || \
  aws kinesis create-stream --stream-name "$STREAM_NAME" --shard-count 1
aws kinesis wait stream-exists --stream-name "$STREAM_NAME"

############################################################################
log "Step 6 - IAM roles (least privilege)"
mkrole() { # name trust-file
  aws iam get-role --role-name "$1" >/dev/null 2>&1 || \
    aws iam create-role --role-name "$1" --assume-role-policy-document "file://$2" >/dev/null
}
mkrole capstone-lambda-role "$ROOT_DIR/policies/trust-lambda.json"
aws iam attach-role-policy --role-name capstone-lambda-role --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole
aws iam attach-role-policy --role-name capstone-lambda-role --policy-arn arn:aws:iam::aws:policy/AWSXRayDaemonWriteAccess

mkrole capstone-ssm-automation-role "$ROOT_DIR/policies/trust-ssm.json"
aws iam put-role-policy --role-name capstone-ssm-automation-role --policy-name revoke-open-ssh \
  --policy-document "file://$ROOT_DIR/policies/ssm-automation-policy.json"

mkrole capstone-stepfunctions-role "$ROOT_DIR/policies/trust-states.json"
render "$ROOT_DIR/policies/stepfunctions-policy.json" > "$TMP/sfn.json"
aws iam put-role-policy --role-name capstone-stepfunctions-role --policy-name capstone-sfn --policy-document "file://$TMP/sfn.json"

mkrole capstone-eventbridge-role "$ROOT_DIR/policies/trust-events.json"
render "$ROOT_DIR/policies/eventbridge-targets-policy.json" > "$TMP/evt.json"
aws iam put-role-policy --role-name capstone-eventbridge-role --policy-name capstone-targets --policy-document "file://$TMP/evt.json"
echo "Waiting 15s for IAM propagation"; sleep 15

############################################################################
log "Step 7 - Lambda CapstoneEvaluator (X-Ray active)"
( cd "$ROOT_DIR/lambda" && rm -f "$TMP/function.zip" && zip -q "$TMP/function.zip" lambda.py )
if aws lambda get-function --function-name CapstoneEvaluator >/dev/null 2>&1; then
  aws lambda update-function-code --function-name CapstoneEvaluator --zip-file "fileb://$TMP/function.zip" >/dev/null
else
  aws lambda create-function --function-name CapstoneEvaluator --runtime python3.12 \
    --role "arn:aws:iam::${ACCOUNT_ID}:role/capstone-lambda-role" --handler lambda.lambda_handler \
    --zip-file "fileb://$TMP/function.zip" --timeout 10 --tracing-config Mode=Active >/dev/null
fi
aws lambda wait function-active-v2 --function-name CapstoneEvaluator
aws lambda wait function-updated-v2 --function-name CapstoneEvaluator
aws lambda update-function-configuration --function-name CapstoneEvaluator --tracing-config Mode=Active >/dev/null

############################################################################
log "Step 8 - Step Functions CapstoneAutoRemediation (X-Ray enabled)"
render "$ROOT_DIR/stepfunctions/state-machine.json" > "$TMP/sm.json"
if aws stepfunctions describe-state-machine --state-machine-arn "$SM_ARN" >/dev/null 2>&1; then
  aws stepfunctions update-state-machine --state-machine-arn "$SM_ARN" --definition "file://$TMP/sm.json" \
    --tracing-configuration enabled=true >/dev/null
else
  aws stepfunctions create-state-machine --name CapstoneAutoRemediation --definition "file://$TMP/sm.json" \
    --role-arn "arn:aws:iam::${ACCOUNT_ID}:role/capstone-stepfunctions-role" --tracing-configuration enabled=true >/dev/null
fi

############################################################################
log "Step 9 - EventBridge rule + 3-way fan-out"
aws events put-rule --name "$RULE_NAME" --event-pattern "file://$ROOT_DIR/policies/event-pattern.json" \
  --description "NON_COMPLIANT results from restricted-ssh -> SFN, SQS, Kinesis" >/dev/null
EVT_ROLE="arn:aws:iam::${ACCOUNT_ID}:role/capstone-eventbridge-role"
cat > "$TMP/targets.json" <<EOF
[
  {"Id":"remediation-sfn","Arn":"${SM_ARN}","RoleArn":"${EVT_ROLE}",
   "RetryPolicy":{"MaximumRetryAttempts":10,"MaximumEventAgeInSeconds":3600},"DeadLetterConfig":{"Arn":"${DLQ_ARN}"}},
  {"Id":"audit-sqs","Arn":"${QUEUE_ARN}",
   "RetryPolicy":{"MaximumRetryAttempts":10,"MaximumEventAgeInSeconds":3600},"DeadLetterConfig":{"Arn":"${DLQ_ARN}"}},
  {"Id":"stream-kinesis","Arn":"arn:aws:kinesis:${REGION}:${ACCOUNT_ID}:stream/${STREAM_NAME}","RoleArn":"${EVT_ROLE}",
   "KinesisParameters":{"PartitionKeyPath":"\$.detail.resourceId"},
   "RetryPolicy":{"MaximumRetryAttempts":10,"MaximumEventAgeInSeconds":3600},"DeadLetterConfig":{"Arn":"${DLQ_ARN}"}}
]
EOF
aws events put-targets --rule "$RULE_NAME" --targets "file://$TMP/targets.json"

############################################################################
log "Step 10 - CloudWatch alarms -> SNS"
aws cloudwatch put-metric-alarm --alarm-name capstone-remediation-failed \
  --alarm-description "Step Functions auto-remediation execution failed" \
  --namespace AWS/States --metric-name ExecutionsFailed --dimensions "Name=StateMachineArn,Value=${SM_ARN}" \
  --statistic Sum --period 60 --evaluation-periods 1 --threshold 1 --comparison-operator GreaterThanOrEqualToThreshold \
  --treat-missing-data notBreaching --alarm-actions "$TOPIC_ARN"
aws cloudwatch put-metric-alarm --alarm-name capstone-evaluator-errors \
  --alarm-description "CapstoneEvaluator Lambda errors" \
  --namespace AWS/Lambda --metric-name Errors --dimensions Name=FunctionName,Value=CapstoneEvaluator \
  --statistic Sum --period 60 --evaluation-periods 1 --threshold 1 --comparison-operator GreaterThanOrEqualToThreshold \
  --treat-missing-data notBreaching --alarm-actions "$TOPIC_ARN"

log "Deploy complete. Next: ./scripts/test.sh"
