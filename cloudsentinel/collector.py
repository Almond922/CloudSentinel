"""
CloudSentinel - AWS Cloud Configuration Collector

Supports:
    - Read-only AWS inventory collection
    - Authorized CloudGoat lab snapshots
    - IAM, S3, EC2 and network configurations
    - CloudTrail configuration inventory
    - Multiple AWS regions
    - Dataset provenance and fingerprinting

Live IAM authorization paths remain suppressed until
the complete authorization context is independently verified.
"""

import json
import hashlib

from collections import Counter
from datetime import datetime, timezone
from urllib.parse import unquote

import boto3

from botocore.exceptions import (
    ClientError,
    BotoCoreError
)


# ==================================================
# 1. HELPER FUNCTIONS
# ==================================================

def as_list(value):

    if value is None:
        return []

    if isinstance(value, list):
        return value

    return [value]


def parse_document(document):

    if isinstance(document, str):
        return json.loads(unquote(document))

    return document or {}


def normalize_policy(document):

    document = parse_document(document)

    normalized = []

    for statement in as_list(
        document.get("Statement", [])
    ):

        normalized.append({

            "effect": statement.get("Effect"),

            "actions": as_list(
                statement.get("Action")
            ),

            "resources": as_list(
                statement.get("Resource")
            ),

            "condition": bool(
                statement.get("Condition")
            ),

            "raw_condition": statement.get(
                "Condition", {}
            ),

            "unsupported": (
                "NotAction" in statement
                or "NotResource" in statement
            )
        })

    return normalized


def serialize(data):

    return json.dumps(
        data,
        sort_keys=True,
        default=str
    )


# ==================================================
# 2. MAIN COLLECTOR CLASS
# ==================================================

class AWSCollector:

    def __init__(self, profile, region):

        self.profile = profile
        self.region = region

        self.session = boto3.Session(
            profile_name=profile,
            region_name=region
        )

        self.resources = []
        self.errors = []

        self.account_id = None
        self.partition = "aws"

        self.inventory = {
            "iam_groups": [],
            "iam_policies": [],
            "vpcs": [],
            "subnets": [],
            "cloudtrail": []
        }

    # ==============================================
    # ERROR HANDLING
    # ==============================================

    def record_error(self, service, operation, error):

        self.errors.append({

            "service": service,

            "operation": operation,

            "message": str(error)
        })

    def safe_call(
        self,
        service,
        operation,
        function,
        default=None,
        **kwargs
    ):

        try:

            return function(**kwargs)

        except (ClientError, BotoCoreError) as error:

            self.record_error(
                service,
                operation,
                error
            )

            return default

    def paginate(
        self,
        client,
        service,
        operation,
        **kwargs
    ):

        try:

            if client.can_paginate(operation):

                paginator = client.get_paginator(
                    operation
                )

                yield from paginator.paginate(
                    **kwargs
                )

            else:

                function = getattr(
                    client,
                    operation
                )

                yield function(**kwargs)

        except (ClientError, BotoCoreError) as error:

            self.record_error(
                service,
                operation,
                error
            )

    # ==============================================
    # 3. AWS ACCOUNT IDENTIFICATION
    # ==============================================

    def collect_account(self):

        sts = self.session.client("sts")

        identity = sts.get_caller_identity()

        self.account_id = identity["Account"]

        self.partition = identity["Arn"].split(":")[1]

        print(
            f"[+] AWS account: {self.account_id}"
        )

    # ==============================================
    # 4. IAM DATA COLLECTION
    # ==============================================

    def collect_iam(self):

        print("[+] Collecting IAM configurations")

        iam = self.session.client("iam")

        pages = list(

            self.paginate(
                iam,
                "iam",
                "get_account_authorization_details"
            )
        )

        policies = {}
        groups = {}

        # Collect managed policies and IAM groups.

        for page in pages:

            for policy in page.get("Policies", []):

                document = {}

                for version in policy.get(
                    "PolicyVersionList", []
                ):

                    if version.get(
                        "IsDefaultVersion"
                    ):

                        document = parse_document(
                            version.get("Document")
                        )

                        break

                policies[policy["Arn"]] = (
                    normalize_policy(document)
                )

                self.inventory[
                    "iam_policies"
                ].append({

                    "id": policy["Arn"],

                    "name": policy["PolicyName"],

                    "type": "managed_policy",

                    "attachment_count": policy.get(
                        "AttachmentCount"
                    ),

                    "document": document
                })

            for group in page.get(
                "GroupDetailList", []
            ):

                groups[group["GroupName"]] = group

                self.inventory[
                    "iam_groups"
                ].append({

                    "id": group["Arn"],

                    "name": group["GroupName"],

                    "type": "group",

                    "inline_policies": group.get(
                        "GroupPolicyList", []
                    ),

                    "attached_policies": group.get(
                        "AttachedManagedPolicies", []
                    )
                })

        # Resolve inline and attached policies.

        def get_statements(identity, kind):

            statements = []

            for policy in identity.get(
                kind + "PolicyList", []
            ):

                statements.extend(

                    normalize_policy(
                        policy["PolicyDocument"]
                    )
                )

            for policy in identity.get(
                "AttachedManagedPolicies", []
            ):

                arn = policy["PolicyArn"]

                if arn in policies:

                    statements.extend(
                        policies[arn]
                    )

                else:

                    self.record_error(
                        "iam",
                        "resolve_managed_policy",
                        f"Unresolved policy: {arn}"
                    )

            return statements

        # Collect users and roles.

        for page in pages:

            for kind in ("User", "Role"):

                for identity in page.get(
                    kind + "DetailList", []
                ):

                    statements = get_statements(
                        identity,
                        kind
                    )

                    group_names = identity.get(
                        "GroupList", []
                    )

                    for group_name in group_names:

                        group = groups.get(
                            group_name
                        )

                        if group is not None:

                            statements.extend(

                                get_statements(
                                    group,
                                    "Group"
                                )
                            )

                    resource = {

                        "id": identity["Arn"],

                        "type": kind.lower(),

                        "name": identity.get(
                            kind + "Name"
                        ),

                        "account_id": self.account_id,

                        "statements": statements,

                        "groups": group_names,

                        "attached_policies": (
                            identity.get(
                                "AttachedManagedPolicies",
                                []
                            )
                        ),

                        "permission_boundary": (
                            identity.get(
                                "PermissionsBoundary"
                            )
                        ),

                        "created_at": identity.get(
                            "CreateDate"
                        ),

                        # Authorization context remains
                        # incomplete for live identities.

                        "restricted": True,

                        "entry": False,

                        "trust": [],

                        "raw_trust": parse_document(
                            identity.get(
                                "AssumeRolePolicyDocument"
                            )
                        )
                    }

                    # Collect MFA status for IAM users.

                    if kind == "User":

                        mfa = self.safe_call(

                            "iam",

                            "list_mfa_devices",

                            iam.list_mfa_devices,

                            UserName=identity[
                                "UserName"
                            ]
                        )

                        resource["mfa"] = (

                            bool(
                                mfa.get("MFADevices")
                            )

                            if mfa is not None

                            else None
                        )

                        resource["password_last_used"] = (
                            identity.get(
                                "PasswordLastUsed"
                            )
                        )

                    self.resources.append(resource)

    # ==============================================
    # 5. S3 DATA COLLECTION
    # ==============================================

    def collect_s3(self):

        print("[+] Collecting S3 configurations")

        s3 = self.session.client("s3")

        for page in self.paginate(
            s3,
            "s3",
            "list_buckets"
        ):

            for bucket in page.get("Buckets", []):

                name = bucket["Name"]

                location = self.safe_call(

                    "s3",

                    "get_bucket_location",

                    s3.get_bucket_location,

                    Bucket=name
                )

                bucket_region = None

                if location is not None:

                    bucket_region = (
                        location.get(
                            "LocationConstraint"
                        ) or "us-east-1"
                    )

                    if bucket_region == "EU":
                        bucket_region = "eu-west-1"

                regional_s3 = self.session.client(

                    "s3",

                    region_name=(
                        bucket_region or self.region
                    )
                )

                resource = {

                    "id": (
                        f"arn:{self.partition}:s3:::{name}"
                    ),

                    "type": "bucket",

                    "name": name,

                    "region": bucket_region,

                    "account_id": self.account_id,

                    "created_at": bucket.get(
                        "CreationDate"
                    ),

                    # Asset importance must be
                    # assigned during lab annotation.

                    "criticality": 0,

                    "restricted": True,

                    "public_block": None,

                    "public_read": None
                }

                # Public access block configuration.

                block = self.safe_call(

                    "s3",

                    "get_public_access_block",

                    regional_s3.get_public_access_block,

                    Bucket=name
                )

                if block is not None:

                    config = block.get(
                        "PublicAccessBlockConfiguration",
                        {}
                    )

                    resource[
                        "public_block_configuration"
                    ] = config

                    resource["public_block"] = all(

                        config.get(key) is True

                        for key in (

                            "BlockPublicAcls",

                            "IgnorePublicAcls",

                            "BlockPublicPolicy",

                            "RestrictPublicBuckets"
                        )
                    )

                # Public bucket policy status.

                status = self.safe_call(

                    "s3",

                    "get_bucket_policy_status",

                    regional_s3.get_bucket_policy_status,

                    Bucket=name
                )

                resource["policy_is_public"] = (

                    status.get(
                        "PolicyStatus", {}
                    ).get("IsPublic")

                    if status is not None

                    else None
                )

                # Bucket encryption.

                encryption = self.safe_call(

                    "s3",

                    "get_bucket_encryption",

                    regional_s3.get_bucket_encryption,

                    Bucket=name
                )

                resource["encryption"] = (

                    encryption.get(
                        "ServerSideEncryptionConfiguration"
                    )

                    if encryption is not None

                    else None
                )

                # Bucket versioning.

                versioning = self.safe_call(

                    "s3",

                    "get_bucket_versioning",

                    regional_s3.get_bucket_versioning,

                    Bucket=name
                )

                resource["versioning"] = (

                    versioning.get(
                        "Status", "NotEnabled"
                    )

                    if versioning is not None

                    else None
                )

                self.resources.append(resource)

    # ==============================================
    # 6. EC2 INSTANCE COLLECTION
    # ==============================================

    def collect_ec2(self, region):

        print(
            f"[+] Collecting EC2 instances: {region}"
        )

        ec2 = self.session.client(

            "ec2",

            region_name=region
        )

        for page in self.paginate(

            ec2,

            "ec2",

            "describe_instances"
        ):

            for reservation in page.get(
                "Reservations", []
            ):

                for instance in reservation.get(
                    "Instances", []
                ):

                    metadata = instance.get(
                        "MetadataOptions", {}
                    )

                    tokens = metadata.get(
                        "HttpTokens"
                    )

                    endpoint = metadata.get(
                        "HttpEndpoint"
                    )

                    resource = {

                        "id": instance["InstanceId"],

                        "type": "instance",

                        "region": region,

                        "account_id": self.account_id,

                        "instance_type": instance.get(
                            "InstanceType"
                        ),

                        "state": instance.get(
                            "State", {}
                        ).get("Name"),

                        "public_ip": instance.get(
                            "PublicIpAddress"
                        ),

                        "private_ip": instance.get(
                            "PrivateIpAddress"
                        ),

                        "vpc_id": instance.get(
                            "VpcId"
                        ),

                        "subnet_id": instance.get(
                            "SubnetId"
                        ),

                        "security_groups": [

                            group["GroupId"]

                            for group in instance.get(
                                "SecurityGroups", []
                            )
                        ],

                        "iam_instance_profile": (
                            instance.get(
                                "IamInstanceProfile"
                            )
                        ),

                        "metadata_options": metadata,

                        "imdsv1": (

                            False

                            if endpoint == "disabled"

                            else tokens == "optional"

                            if tokens is not None

                            else None
                        ),

                        "criticality": 0
                    }

                    self.resources.append(resource)

    # ==============================================
    # 7. SECURITY GROUP COLLECTION
    # ==============================================

    def collect_security_groups(self, region):

        print(
            f"[+] Collecting security groups: {region}"
        )

        ec2 = self.session.client(

            "ec2",

            region_name=region
        )

        for page in self.paginate(

            ec2,

            "ec2",

            "describe_security_groups"
        ):

            for group in page.get(
                "SecurityGroups", []
            ):

                open_admin = False

                for rule in group.get(
                    "IpPermissions", []
                ):

                    protocol = rule.get(
                        "IpProtocol"
                    )

                    public_ipv4 = any(

                        ip.get("CidrIp") == "0.0.0.0/0"

                        for ip in rule.get(
                            "IpRanges", []
                        )
                    )

                    public_ipv6 = any(

                        ip.get("CidrIpv6") == "::/0"

                        for ip in rule.get(
                            "Ipv6Ranges", []
                        )
                    )

                    admin_port = (

                        protocol == "-1"

                        or (

                            protocol in ("tcp", "6")

                            and any(

                                rule.get(
                                    "FromPort", 65536
                                )

                                <= port <=

                                rule.get(
                                    "ToPort", -1
                                )

                                for port in (22, 3389)
                            )
                        )
                    )

                    if admin_port and (
                        public_ipv4 or public_ipv6
                    ):

                        open_admin = True

                resource = {

                    "id": group["GroupId"],

                    "type": "security_group",

                    "name": group.get("GroupName"),

                    "region": region,

                    "account_id": self.account_id,

                    "vpc_id": group.get("VpcId"),

                    "open_admin": open_admin,

                    "ingress_rules": group.get(
                        "IpPermissions", []
                    ),

                    "egress_rules": group.get(
                        "IpPermissionsEgress", []
                    )
                }

                self.resources.append(resource)

    # ==============================================
    # 8. VPC AND SUBNET COLLECTION
    # ==============================================

    def collect_network(self, region):

        print(
            f"[+] Collecting network inventory: {region}"
        )

        ec2 = self.session.client(

            "ec2",

            region_name=region
        )

        for page in self.paginate(

            ec2,

            "ec2",

            "describe_vpcs"
        ):

            for vpc in page.get("Vpcs", []):

                self.inventory["vpcs"].append({

                    "id": vpc["VpcId"],

                    "type": "vpc",

                    "region": region,

                    "cidr": vpc.get("CidrBlock"),

                    "is_default": vpc.get(
                        "IsDefault"
                    ),

                    "state": vpc.get("State")
                })

        for page in self.paginate(

            ec2,

            "ec2",

            "describe_subnets"
        ):

            for subnet in page.get("Subnets", []):

                self.inventory["subnets"].append({

                    "id": subnet["SubnetId"],

                    "type": "subnet",

                    "region": region,

                    "vpc_id": subnet.get("VpcId"),

                    "cidr": subnet.get("CidrBlock"),

                    "availability_zone": subnet.get(
                        "AvailabilityZone"
                    ),

                    "map_public_ip": subnet.get(
                        "MapPublicIpOnLaunch"
                    )
                })

    # ==============================================
    # 9. CLOUDTRAIL CONFIGURATION COLLECTION
    # ==============================================

    def collect_cloudtrail(self, region):

        print(
            f"[+] Collecting CloudTrail: {region}"
        )

        cloudtrail = self.session.client(

            "cloudtrail",

            region_name=region
        )

        response = self.safe_call(

            "cloudtrail",

            "describe_trails",

            cloudtrail.describe_trails,

            includeShadowTrails=False
        )

        if response is None:
            return

        for trail in response.get("trailList", []):

            home_region = trail.get(
                "HomeRegion", region
            )

            if home_region != region:
                continue

            status = self.safe_call(

                "cloudtrail",

                "get_trail_status",

                cloudtrail.get_trail_status,

                Name=trail.get(
                    "TrailARN", trail["Name"]
                )
            )

            self.inventory["cloudtrail"].append({

                "id": trail.get("TrailARN"),

                "type": "cloudtrail",

                "name": trail.get("Name"),

                "region": home_region,

                "multi_region": trail.get(
                    "IsMultiRegionTrail"
                ),

                "log_validation": trail.get(
                    "LogFileValidationEnabled"
                ),

                "s3_bucket": trail.get(
                    "S3BucketName"
                ),

                "logging_enabled": (

                    status.get("IsLogging")

                    if status is not None

                    else None
                )
            })

    # ==============================================
    # 10. GENERATE DATASET SNAPSHOT
    # ==============================================

    def run(
        self,
        regions=None,
        source="aws",
        scenario=None,
        run_id=None
    ):

        regions = list(
            dict.fromkeys(
                regions or [self.region]
            )
        )

        self.collect_account()

        self.collect_iam()

        self.collect_s3()

        for region in regions:

            self.collect_ec2(region)

            self.collect_security_groups(region)

            self.collect_network(region)

            self.collect_cloudtrail(region)

        resource_counts = dict(

            Counter(

                resource["type"]

                for resource in self.resources
            )
        )

        fingerprint_data = {

            "resources": sorted(

                self.resources,

                key=lambda item: (
                    item.get("region") or "",
                    item["id"]
                )
            ),

            "inventory": self.inventory
        }

        fingerprint = hashlib.sha256(

            serialize(
                fingerprint_data
            ).encode("utf-8")

        ).hexdigest()

        snapshot = {

            "schema_version": "2.0",

            "mode": "live",

            "source": source,

            "synthetic": False,

            "account_id": self.account_id,

            "resources": self.resources,

            "inventory": self.inventory,

            "errors": self.errors,

            # Ground truth must be independently
            # annotated after collection.

            "expected_paths": None,

            "expected_findings": None,

            "metadata": {

                "scenario": scenario,

                "run_id": run_id,

                "regions": regions,

                "collected_at": datetime.now(
                    timezone.utc
                ).isoformat(),

                "collection_method": (
                    "Boto3 read-only AWS APIs"
                ),

                "ground_truth_status": (
                    "pending_review"
                ),

                "collection_status": (

                    "partial"

                    if self.errors

                    else "completed"
                ),

                "resource_counts": resource_counts,

                "total_resources": len(
                    self.resources
                ),

                "inventory_counts": {

                    key: len(value)

                    for key, value
                    in self.inventory.items()
                },

                "fingerprint": fingerprint
            },

            "limitations": [

                "SCPs and session policies are not resolved.",

                "Permission boundaries are collected but not evaluated.",

                "Resource-based authorization is not fully evaluated.",

                "Live IAM attack paths are suppressed.",

                "Public bucket policy status does not establish public object readability.",

                "CloudTrail configuration is collected, not event logs.",

                "Asset criticality requires independent annotation.",

                "Inventory is account-wide, not automatically isolated to CloudGoat resources.",

                "Fingerprint is not proof of independent scenario diversity."
            ]
        }

        print("\n[+] Collection completed")

        print(
            f"[+] Resources: {len(self.resources)}"
        )

        print(
            f"[+] Collection errors: {len(self.errors)}"
        )

        # Ensure compatibility with existing JSON
        # exporters, including AWS datetime fields.

        return json.loads(
            serialize(snapshot)
        )


# ==================================================
# 11. BACKWARD-COMPATIBLE COLLECT FUNCTION
# ==================================================

def collect(
    profile,
    region,
    regions=None,
    source="aws",
    scenario=None,
    run_id=None
):

    collector = AWSCollector(
        profile,
        region
    )

    return collector.run(

        regions=regions,

        source=source,

        scenario=scenario,

        run_id=run_id
    )