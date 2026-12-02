#!/usr/bin/env bash
# Remove every Week 8 resource. Leaves the shared Config recorder only if KEEP_CONFIG=1.
set -uo pipefail
export AWS_DEFAULT_REGION="${AWS_REGION:-us-east-1}"
ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
R="$AWS_DEFAULT_REGION"
aws events remove-targets --rule ConfigNonCompliantRule --ids remediation-sfn audit-sqs stream-kinesis
aws events delete-rule --name ConfigNonCompliantRule
aws stepfunctions delete-state-machine --state-machine-arn "arn:aws:states:$R:$ACCOUNT_ID:stateMachine:CapstoneAutoRemediation"
aws lambda delete-function --function-name CapstoneEvaluator
aws logs delete-log-group --log-group-name /aws/lambda/CapstoneEvaluator
aws kinesis delete-stream --stream-name capstone-event-stream --enforce-consumer-deletion
for Q in capstone-audit-queue capstone-eventbridge-dlq; do
  aws sqs delete-queue --queue-url "$(aws sqs get-queue-url --queue-name $Q --query QueueUrl --output text)"
done
aws cloudwatch delete-alarms --alarm-names capstone-remediation-failed capstone-evaluator-errors
aws configservice delete-config-rule --config-rule-name restricted-ssh
SG_ID="$(aws ec2 describe-security-groups --filters Name=group-name,Values=capstone-test-open-ssh --query 'SecurityGroups[0].GroupId' --output text)"
[ "$SG_ID" != "None" ] && aws ec2 delete-security-group --group-id "$SG_ID"
for ROLE in capstone-lambda-role capstone-ssm-automation-role capstone-stepfunctions-role capstone-eventbridge-role; do
  for P in $(aws iam list-attached-role-policies --role-name $ROLE --query 'AttachedPolicies[].PolicyArn' --output text); do aws iam detach-role-policy --role-name $ROLE --policy-arn $P; done
  for P in $(aws iam list-role-policies --role-name $ROLE --query 'PolicyNames' --output text); do aws iam delete-role-policy --role-name $ROLE --policy-name $P; done
  aws iam delete-role --role-name $ROLE
done
if [ "${KEEP_CONFIG:-0}" != "1" ]; then
  REC="$(aws configservice describe-configuration-recorders --query 'ConfigurationRecorders[0].name' --output text)"
  aws configservice stop-configuration-recorder --configuration-recorder-name "$REC"
  aws configservice delete-delivery-channel --delivery-channel-name default
  aws configservice delete-configuration-recorder --configuration-recorder-name "$REC"
  aws s3 rm "s3://capstone-config-bucket-$ACCOUNT_ID" --recursive && aws s3api delete-bucket --bucket "capstone-config-bucket-$ACCOUNT_ID"
fi
TOPIC="arn:aws:sns:$R:$ACCOUNT_ID:capstone-alerts"
[ "${KEEP_TOPIC:-0}" != "1" ] && aws sns delete-topic --topic-arn "$TOPIC"
echo "Week 8 teardown complete"
