#!/usr/bin/env bash
# Reset the test SG to compliant, wait for Config to agree, then run the full test again.
set -euo pipefail
export AWS_DEFAULT_REGION="${AWS_REGION:-us-east-1}"
SG_ID="$(aws ec2 describe-security-groups --filters Name=group-name,Values=capstone-test-open-ssh --query 'SecurityGroups[0].GroupId' --output text)"
aws ec2 revoke-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr 0.0.0.0/0 >/dev/null 2>&1 || true
for i in $(seq 1 40); do
  S="$(aws configservice get-compliance-details-by-resource --resource-type AWS::EC2::SecurityGroup --resource-id "$SG_ID" \
     --query "EvaluationResults[?EvaluationResultIdentifier.EvaluationResultQualifier.ConfigRuleName=='restricted-ssh'].ComplianceType | [0]" --output text)"
  echo "  [$(date +%T)] reset - $SG_ID is $S"; [ "$S" = "COMPLIANT" ] && break
  [ $((i % 6)) -eq 0 ] && aws configservice start-config-rules-evaluation --config-rule-names restricted-ssh >/dev/null 2>&1 || true
  sleep 15
done
exec "$(dirname "$0")/test.sh"
