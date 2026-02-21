import json
import os
import urllib.request
import boto3

# Initialize the EC2 client
ec2 = boto3.client("ec2")

def env(name: str, required: bool = True, default: str | None = None) -> str | None:
    """Helper to read environment variables."""
    val = os.environ.get(name, default)
    if required and (val is None or str(val).strip() == ""):
        raise RuntimeError(f"Missing env var: {name}")
    return val

# --- CONFIGURATION ---
# I have hardcoded these based on your logs to ensure the function actually starts.
SLACK_WEBHOOK_URL = "https://hooks.slack.com/services/xxxxxx/xxxxxkE6m"
QUARANTINE_SG_ID = "sg-xxxxxxxxxxxx"
HONEYPOT_INSTANCE_ID = "i-xxxxxxxxxxxxx"

# These still use the env() helper with proper KEY names and defaults
TAG_KEY = env("HONEYPOT_TAG_KEY", required=False, default="Compromised")
TAG_VALUE = env("HONEYPOT_TAG_VALUE", required=False, default="HoneytokenUsed")

def post_to_slack(message: str):
    if not SLACK_WEBHOOK_URL:
        return
    payload = json.dumps({"text": message}).encode("utf-8")
    req = urllib.request.Request(
        SLACK_WEBHOOK_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            resp.read()
    except Exception as e:
        print(f"Failed to post to Slack: {e}")

def lambda_handler(event, context):
    # Extract details from the CloudWatch/EventBridge event
    detail = event.get("detail", {})

    event_name = detail.get("eventName", "UnknownEvent")
    event_source = detail.get("eventSource", "UnknownSource")
    user_identity = detail.get("userIdentity", {})
    username = user_identity.get("userName") or user_identity.get("arn") or "UnknownUser"
    source_ip = detail.get("sourceIPAddress", "UnknownIP")

    print(f"Processing event {event_name} from {username}")

    try:
        # 1) Read current SGs so we can report them in the alert
        resp = ec2.describe_instances(InstanceIds=[HONEYPOT_INSTANCE_ID])
        inst = resp["Reservations"][0]["Instances"][0]
        current_sgs = [sg["GroupId"] for sg in inst.get("SecurityGroups", [])]

        # 2) Replace SGs with the quarantine group only
        ec2.modify_instance_attribute(
            InstanceId=HONEYPOT_INSTANCE_ID,
            Groups=[QUARANTINE_SG_ID],
        )

        # 3) Tag the instance for visibility
        ec2.create_tags(
            Resources=[HONEYPOT_INSTANCE_ID],
            Tags=[
                {"Key": TAG_KEY, "Value": TAG_VALUE},
                {"Key": "LastHoneytokenEvent", "Value": f"{event_source}:{event_name}"},
            ],
        )

        # 4) Notify Slack
        msg = (
            "🚨 *HONEYTOKEN TRIGGERED*\n"
            f"• *Event:* {event_source}:{event_name}\n"
            f"• *Actor:* {username}\n"
            f"• *Source IP:* {source_ip}\n"
            f"• *Instance Isolated:* `{HONEYPOT_INSTANCE_ID}`\n"
            f"• *Previous SGs:* {', '.join(current_sgs)}\n"
            f"• *New SG:* `{QUARANTINE_SG_ID}`"
        )
        post_to_slack(msg)

        return {
            "status": "success",
            "instance_id": HONEYPOT_INSTANCE_ID,
            "previous_sgs": current_sgs,
            "new_sg": QUARANTINE_SG_ID
        }

    except Exception as e:
        print(f"Error during isolation: {str(e)}")
        raise e