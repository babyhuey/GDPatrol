# GDPatrol

> **Status:** Actively maintained fork. The original repository was archived; this fork carries the project forward.

A Serverless Security Orchestration Automation and Response (SOAR) Framework for AWS GuardDuty.
The GDPatrol Lambda function receives the GuardDuty findings through the CloudWatch Event Rule and executes
the appropriate actions to mitigate the threats according to their types and severity.
The deployment script will enable GuardDuty and deploy the GDPatrol Lambda function in all
supported regions.

## Important Notes

### Network ACL Entry Limits
- Each Network ACL has a limit of 20 rules per direction (inbound/outbound)
- When this limit is reached, GDPatrol will automatically delete the oldest entry to make room for new ones
- The system uses DynamoDB to track entry creation times for proper cleanup

### DynamoDB Tables
The system requires two DynamoDB tables:
1. `GDPatrol` - Stores Network ACL entry information
   - Primary Key: `network_acl_id` (String)
   - Sort Key: `created_at` (String)
2. `GDPatrol_lock` - Used for distributed locking
   - Primary Key: `lock_id` (String)

### Environment Variables
- `DELETE_NACL_ENTRY_DRY_RUN` (default: "False") - Set to "True" to test NACL entry deletion without actually deleting
- `SLACK_WEB_HOOK_URL` - Optional: fallback webhook URL for Slack notifications (normally read from the `/gdpatrol/slack_webhook_url` SSM parameter instead)
- `GD_PATROL_TABLE` (default: "GDPatrol") - DynamoDB table name
- `GD_PATROL_LOCK_TABLE` (default: "GDPatrol_lock") - DynamoDB lock table name
- `GD_PATROL_PROTECTED_USERS` - Optional: comma-separated IAM users that must never be auto-disabled (root is always protected)
- `GD_PATROL_NACL_RULE_LIMIT` (default: 20) - Set to match the account's "Rules per network ACL" quota if raised

## AI-Powered Analysis

GDPatrol uses Claude Sonnet 4.6 on AWS Bedrock to provide AI-enhanced security analysis for notable
findings. A Slack notification is sent when a finding's severity is greater than 5, or when a playbook
action that was attempted failed (actions skipped because they fall below the execution gate do not
notify). Before posting, the alert is first sent to Claude for analysis. The AI provides:

- A human-friendly explanation of the alert
- Potential impact and severity assessment
- Investigation and remediation recommendations
- Additional context for the security team

The AI analysis is appended to the Slack message as an "AI Analysis" field. If the Bedrock call fails,
the Slack notification is still sent without the analysis.

## Supported Actions

* blacklist_ip (at the VPC level, using a Network ACL)
* whitelist_ip
* blacklist_domain (resolves domain to IP and blacklists it)
* quarantine_instance (deny all traffic ingress and egress to the EC2 instance)
* snapshot_instance
* disable_account (disable every action for a particular account)
* disable_ec2_access
* enable_ec2_access
* disable_sg_access (Disable Security Group Access)
* enable_sg_access
* asg_detach_instance (detach instance from an auto scaling group)

The actions to be executed are configured in the config.json file:
```json
{
  "type": "Backdoor:EC2/C&CActivity.B!DNS",
  "actions": ["blacklist_domain", "asg_detach_instance", "quarantine_instance", "snapshot_instance"],
  "reliability": 5
}
```

## Supported Finding Types

GDPatrol handles findings from multiple AWS resource types:

- **EC2 instances** - Backdoors, trojans, cryptocurrency mining, unauthorized access, port probes, SSH brute force
- **IAM users** - Pen testing, persistence, reconnaissance, stealth, unauthorized access
- **RDS databases** - Credential access (brute force, malicious/Tor IP logins), discovery probes

### Supported Action Types
- `DNS_REQUEST` - Domain-based threats
- `AWS_API_CALL` - API-based threats
- `NETWORK_CONNECTION` - Network-based threats
- `PORT_PROBE` - Port scanning
- `RDS_LOGIN_ATTEMPT` - RDS database login attempts

## Getting Started

### Prerequisites

* Python 3.14 or later
* Boto3 >= 1.39.0
* Requests >= 2.32.0
* [uv](https://docs.astral.sh/uv/)

### Installing
Clone the project and install dependencies:
```bash
uv pip install -r requirements.txt
```

Then run the deployment file:
```bash
python3 deploy.py
```

To enable Slack notifications, export `SLACK_WEB_HOOK_URL` (or pass `--slack-webhook-url`) before
running `deploy.py` — the script stores it per region as a SecureString SSM parameter
(`/gdpatrol/slack_webhook_url`), which the Lambda reads at runtime; the URL never appears in the
function's environment configuration. See `deploy.env.example` for the full set of deploy-time variables.

The deployment script deploys to all enabled regions sequentially and requires the following permissions:
```
IAM:
List Roles, Delete Role Policy, Delete Role, Create Role, Put Role Policy

Lambda:
List Functions, Delete Function, Create Function, Add Permission

CloudWatch Events:
List Rules, List Targets By Rule, Remove Targets, Delete Rule, Put Rule, Put Targets

GuardDuty:
List Detectors, Create Detector, Update Detector

SSM:
Put Parameter

Bedrock:
InvokeModel (anthropic.claude-sonnet-5-5)

DynamoDB:
CreateTable, PutItem, DeleteItem, Query, GetItem, UpdateItem
```

## Configuration

You can easily create your own playbooks by just adding or removing the actions and changing the reliability in the config.json
for the desired finding type.

By default, all findings are assigned a reliability value of 5: the reliability is then added to the "severity" value
found in the finding JSON, and the actions are only executed if the sum of the two values is 10 or higher.

This ensures that, by default, only the playbooks for the GuardDuty findings with a severity of 5 or higher will be executed, while
providing a way to effectively yet simply modify the behavior by modifying the reliability value of the config file.
The `disable_account` action has a stricter standalone gate — it requires severity >= 7 and a combined
score above 13 — because no automated rollback exists for it.

EC2 instances tagged `Role=nat` are alert-only. GDPatrol runs no actions on them, and posts to Slack whenever a finding
would have triggered one. Restrict who can set that tag, since it switches off remediation for the instance.

Some RDS finding types have higher reliability scores to ensure they trigger at lower severity thresholds:
- Successful brute force: reliability 10 (always triggers)
- Successful login from malicious/Tor IP: reliability 8
- Anomalous successful login: reliability 7
- Failed login from malicious/Tor IP: reliability 6

After any change to the config file locally, run deploy.py again and the script will recreate the Lambda function with
the updated config.json file.

The GuardDuty findings types are documented [here](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types.html).

## Distributed Locking

GDPatrol uses DynamoDB for distributed locking to prevent race conditions when multiple Lambda functions try to modify Network ACLs simultaneously. The locking mechanism:
- Uses a separate DynamoDB table (`GDPatrol_lock`)
- Implements retry logic with configurable max retries and delay
- Includes TTL-based stale lock detection
- Automatically releases locks after operations complete
- Handles lock acquisition failures gracefully

## License

This project is licensed under the MIT License - see the [LICENSE.md](LICENSE.md) file for details

## Acknowledgments

* This project is forked from and builds on the great work of Antonio Sorrentino, the original author of GDPatrol.
* Most of the actions code was adapted from the AWS Phantom app published by Booz Allen Hamilton.

**Note:** By enabling GuardDuty, you might incur in additional costs. However, since the service is
billed per log consumption usage, the cost should be irrelevant for the regions you're not actively using,
so there's no reason to leave it off as you will want to monitor unused regions as well. See GuardDuty pricing
for more details.
