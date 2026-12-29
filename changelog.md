# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- EC2 instances tagged `Role=nat` are alert-only: GDPatrol runs no actions on them and always posts to Slack when a finding would have triggered one
- GuardDuty finding-type coverage for S3 Protection, Lambda Protection, EC2/IAM anomalous-behavior and reputation findings, Runtime Monitoring, and EC2 Malware Protection (68 new playbook entries)
- Kubernetes/EKS audit-log finding coverage with a new KUBERNETES_API_CALL IP-extraction branch (15 playbook entries)
- Integration with AWS Bedrock Claude Sonnet for enhanced Slack message processing
- Comprehensive test suite using pytest for lambda function
- Mock AWS services using moto for testing
- Test fixtures for AWS services and environment variables
- Test cases for various message scenarios including:
  - Basic message processing
  - IP address validation
  - AWS resource detection
  - Error handling
  - Message formatting

### Changed
- Switched AI Analysis from Claude Sonnet 4.6 to Sonnet 5.5 (`global.anthropic.claude-sonnet-5-5`) at low effort; dropped `temperature`, which Sonnet 5.5 rejects, and read the reply by content-block type since responses can start with a thinking block
- Updated lambda function to use AWS Bedrock for message enhancement
- Improved message formatting with better structure and readability
- Enhanced error handling and logging

### Fixed
- `deploy.py` now removes leftover randomly-named EventBridge targets that point at GDPatrol; they made every finding invoke the Lambda twice, and the twin invocations raced on NACL rule numbers
- IP address validation logic
- Environment variable handling in tests
- Import issues with moto library
- Configuration file handling in tests
- Removed dependency on a pre-existing "slack" Lambda Layer (tied to the original account); deploy.py now vendors dependencies directly into the deployment zip via uv
- Blacklisting after a NetworkAclEntryLimitExceeded eviction now retries with a rule number recomputed from a fresh NACL read instead of the pre-eviction one, and shares the NetworkAclEntryAlreadyExists retry loop
- Hitting the NACL rule limit no longer logs at ERROR on every successful block; `create_network_acl_entry` leaves logging to its caller, which still logs real failures at ERROR

### Security & Reliability Improvements
- Aggressive NACL cleanup: when NACL deny rules approach the AWS limit, automatically delete all but the 10 most recent deny rules before adding a new one
- Rule number wraparound: when rule numbers reach the lower bound, start over at 32700 and delete any existing rule at that number
- Improved reliability for blacklisting IPs even when NACLs are near their entry limits
- Enhanced logging for NACL cleanup and blacklisting actions 