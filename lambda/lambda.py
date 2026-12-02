"""CapstoneEvaluator - evaluates AWS Config compliance-change events.

Invoked by the CapstoneAutoRemediation Step Functions workflow. It parses the
EventBridge "Config Rules Compliance Change" event, logs a structured summary
to CloudWatch Logs, and tells the workflow whether remediation is required.
Malformed events are logged and reported, never raised, so the workflow can
route them to its failure path instead of crashing.
"""
import json
import logging
import os

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

REMEDIABLE_TYPES = {"AWS::EC2::SecurityGroup"}


def lambda_handler(event, context):
    logger.info("Event received: %s", json.dumps(event))

    try:
        detail = event["detail"]
        resource_id = detail["resourceId"]
        resource_type = detail["resourceType"]
        rule_name = detail["configRuleName"]
        compliance = detail["newEvaluationResult"]["complianceType"]
    except (KeyError, TypeError) as exc:
        logger.error("Malformed Config event - missing field: %s", exc)
        return {"status": "INVALID_EVENT", "remediate": False, "error": f"missing field {exc}"}

    non_compliant = compliance == "NON_COMPLIANT"
    result = {
        "status": "NON_COMPLIANT_RESOURCE_DETECTED" if non_compliant else "COMPLIANT",
        "remediate": non_compliant and resource_type in REMEDIABLE_TYPES,
        "resourceId": resource_id,
        "resourceType": resource_type,
        "configRuleName": rule_name,
        "region": event.get("region"),
        "account": event.get("account"),
        "eventId": event.get("id"),
    }
    logger.info("Evaluation result: %s", json.dumps(result))
    return result
