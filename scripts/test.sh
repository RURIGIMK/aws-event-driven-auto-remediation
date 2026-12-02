#!/usr/bin/env bash
# End-to-end test: open SSH to the world, let Config + EventBridge + Step Functions fix it.
set -euo pipefail
export AWS_DEFAULT_REGION="${AWS_REGION:-us-east-1}"
ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
SM_ARN="arn:aws:states:${AWS_DEFAULT_REGION}:${ACCOUNT_ID}:stateMachine:CapstoneAutoRemediation"
log() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

VPC_ID="$(aws ec2 describe-vpcs --filters Name=is-default,Values=true --query 'Vpcs[0].VpcId' --output text)"
SG_ID="$(aws ec2 describe-security-groups --filters Name=group-name,Values=capstone-test-open-ssh Name=vpc-id,Values="$VPC_ID" --query 'SecurityGroups[0].GroupId' --output text)"
if [ "$SG_ID" = "None" ]; then
  SG_ID="$(aws ec2 create-security-group --group-name capstone-test-open-ssh --description 'Capstone test SG - intentionally non-compliant' --vpc-id "$VPC_ID" --tag-specifications 'ResourceType=security-group,Tags=[{Key=capstone-scope,Value=week8},{Key=Name,Value=capstone-test-open-ssh}]' --query GroupId --output text)"
fi
BEFORE="$(aws stepfunctions list-executions --state-machine-arn "$SM_ARN" --query 'length(executions)' --output text)"
log "1. Opening SSH (22) to 0.0.0.0/0 on $SG_ID"
aws ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr 0.0.0.0/0 >/dev/null 2>&1 || true
aws ec2 describe-security-groups --group-ids "$SG_ID" --query 'SecurityGroups[0].IpPermissions' --output table

log "2. Waiting for AWS Config to evaluate restricted-ssh (change-triggered, usually 1-5 min)"
for i in $(seq 1 40); do
  STATUS="$(aws configservice get-compliance-details-by-resource --resource-type AWS::EC2::SecurityGroup --resource-id "$SG_ID" \
     --query "EvaluationResults[?EvaluationResultIdentifier.EvaluationResultQualifier.ConfigRuleName=='restricted-ssh'].ComplianceType | [0]" --output text 2>/dev/null || echo None)"
  echo "  [$(date +%T)] restricted-ssh compliance for $SG_ID: $STATUS"
  [ "$STATUS" = "NON_COMPLIANT" ] && break
  [ $((i % 6)) -eq 0 ] && aws configservice start-config-rules-evaluation --config-rule-names restricted-ssh >/dev/null 2>&1 || true
  sleep 15
done

log "3. Waiting for the Step Functions remediation execution"
for i in $(seq 1 30); do
  NOW="$(aws stepfunctions list-executions --state-machine-arn "$SM_ARN" --query 'length(executions)' --output text)"
  EXEC="$(aws stepfunctions list-executions --state-machine-arn "$SM_ARN" --max-results 1 --query 'executions[0].[executionArn,status]' --output text)"
  echo "  [$(date +%T)] latest execution: $EXEC"
  [ "$NOW" -gt "$BEFORE" ] && echo "$EXEC" | grep -Eq 'SUCCEEDED|FAILED' && break
  sleep 10
done

log "4. Security group after remediation"
aws ec2 describe-security-groups --group-ids "$SG_ID" --query 'SecurityGroups[0].IpPermissions' --output table
echo "(empty table = port 22 / 0.0.0.0/0 rule revoked)"
echo "SG_ID=$SG_ID"
