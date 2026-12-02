"""Kinesis + SQS consumer for the Week 8 capstone (run in CloudShell: python3 scripts/consume.py)."""
import json
import boto3

sqs = boto3.client("sqs")
kinesis = boto3.client("kinesis")


def summary(evt):
    d = evt["detail"]
    return f"{evt['time']}  rule={d['configRuleName']}  resource={d['resourceId']}  result={d['newEvaluationResult']['complianceType']}"


print("==> SQS audit queue: capstone-audit-queue")
url = sqs.get_queue_url(QueueName="capstone-audit-queue")["QueueUrl"]
depth = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages"])["Attributes"]
print("   approximate messages:", depth["ApproximateNumberOfMessages"])
msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5, VisibilityTimeout=30).get("Messages", [])
for m in msgs:
    print("   SQS  ", summary(json.loads(m["Body"])))

print("\n==> Kinesis stream: capstone-event-stream")
shard = kinesis.list_shards(StreamName="capstone-event-stream")["Shards"][0]["ShardId"]
it = kinesis.get_shard_iterator(StreamName="capstone-event-stream", ShardId=shard, ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
records = kinesis.get_records(ShardIterator=it, Limit=50)["Records"]
for r in records:
    print(f"   KDS   seq={r['SequenceNumber'][-8:]} pk={r['PartitionKey']}  ", summary(json.loads(r["Data"])))
print("   records read:", len(records))

print("\n==> EventBridge DLQ: capstone-eventbridge-dlq (0 = every delivery succeeded)")
dlq = sqs.get_queue_url(QueueName="capstone-eventbridge-dlq")["QueueUrl"]
print("   approximate messages:",
      sqs.get_queue_attributes(QueueUrl=dlq, AttributeNames=["ApproximateNumberOfMessages"])["Attributes"]["ApproximateNumberOfMessages"])
