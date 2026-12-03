import json
import random
from pathlib import Path

# ==========================================
# DATASET CONFIGURATION
# ==========================================

NUM_ENVIRONMENTS = 160
RANDOM_SEED = 42

ROOT = Path(__file__).parent / "data" / "benchmark"
SYNTHETIC_DIR = ROOT / "synthetic"
BASELINE_DIR = ROOT / "baselines"

SCENARIOS = [
    "normal_configuration",
    "missing_mfa",
    "public_access_block_disabled",
    "explicit_deny",
    "missing_role_trust",
    "missing_storage_permission",
    "restricted_identity",
    "conditional_permission",
    "excessive_permission",
    "imdsv1_enabled",
    "open_administrative_port",
    "multiple_missing_mfa",
    "high_criticality_asset",
    "multiple_storage_findings",
    "restricted_role",
    "least_privilege_configuration",
    "mixed_security_findings",
    "iam_configuration_drift",
    "storage_configuration_drift",
    "network_configuration_drift",
    "long_role_chain",
    "branching_role_paths",
    "confirmed_public_read",
    "blocked_intermediate_trust"
]


# ==========================================
# IAM POLICY STATEMENT
# ==========================================

def stmt(action, resource, effect="Allow"):
    return {
        "effect": effect,
        "actions": [action],
        "resources": [resource]
    }


# ==========================================
# IAM USER GENERATION
# ==========================================

def generate_users(account, count, rng):

    users = []

    for i in range(count):

        user = {
            "id": (
                f"arn:aws:iam::{account}:user/user-{i}"
            ),
            "type": "user",
            "entry": False,
            "mfa": True,
            "restricted": False,
            "statements": []
        }

        users.append(user)

    return users


# ==========================================
# IAM ROLE GENERATION
# ==========================================

def generate_roles(account, count):

    roles = []

    for i in range(count):

        role = {
            "id": (
                f"arn:aws:iam::{account}:role/role-{i}"
            ),
            "type": "role",
            "trust": [],
            "restricted": False,
            "statements": []
        }

        roles.append(role)

    return roles


# ==========================================
# S3 BUCKET GENERATION
# ==========================================

def generate_buckets(index, count, rng):

    buckets = []

    for i in range(count):

        bucket = {
            "id": (
                f"arn:aws:s3:::synthetic-{index}-{i}"
            ),
            "type": "bucket",
            "criticality": rng.randint(1, 10),
            "public_read": False,
            "public_block": True
        }

        buckets.append(bucket)

    return buckets


# ==========================================
# EC2 INSTANCE GENERATION
# ==========================================

def generate_instances(index, count, rng):

    instances = []

    for i in range(count):

        instance = {
            "id": f"synthetic-ec2-{index}-{i}",
            "type": "instance",
            "criticality": rng.randint(1, 10),
            "imdsv1": False,
            "public_ip": None
        }

        instances.append(instance)

    return instances


# ==========================================
# SECURITY GROUP GENERATION
# ==========================================

def generate_security_groups(index, count):

    groups = []

    for i in range(count):

        group = {
            "id": f"synthetic-sg-{index}-{i}",
            "type": "security_group",
            "open_admin": False
        }

        groups.append(group)

    return groups


# ==========================================
# NORMAL PERMISSION ASSIGNMENT
# ==========================================

def assign_permissions(users, roles, buckets, rng):

    # Reserve user 0 and roles 0–3 for controlled path fixtures.
    # Background identities cannot reach the reserved roles.
    for role in roles[4:]:
        for bucket in rng.sample(buckets, rng.randint(1, min(3, len(buckets)))):
            role["statements"].append(stmt("s3:GetObject", bucket["id"] + "/*"))
    for user in users[1:]:
        role = rng.choice(roles[4:])
        link(user, role)


def link(source, target):
    source["statements"].append(stmt("sts:AssumeRole", target["id"]))
    target["trust"].append(source["id"])


def setup_path_fixture(mode, users, roles, buckets):
    """Construct controlled routes and labels without importing the detector."""
    user, r0, r1, r2, r3 = users[0], *roles[:4]
    bucket = buckets[0]
    user["entry"] = True
    user["entry_reason"] = "Hypothetical compromised identity; synthetic fixture"
    bucket["criticality"] = 9
    link(user, r0)
    link(r0, r1)
    chain = [user, r0, r1]
    if mode == 20:
        link(r1, r2)
        link(r2, r3)
        chain += [r2, r3]
    chain[-1]["statements"].append(stmt("s3:GetObject", bucket["id"] + "/*"))
    expected = [[n["id"] for n in chain + [bucket]]]
    if mode == 21:
        link(r0, r2)
        r2["statements"].append(stmt("s3:GetObject", bucket["id"] + "/*"))
        expected.append([n["id"] for n in [user, r0, r2, bucket]])
    return expected


# ==========================================
# APPLY SECURITY SCENARIOS
# ==========================================

def apply_scenario(
    mode,
    users,
    roles,
    buckets,
    instances,
    groups
):

    expected_findings = []

    user = users[0]
    role = roles[0]
    bucket = buckets[0]

    if mode == 0:

        # Normal configuration
        pass

    elif mode == 1:

        user["mfa"] = False
        expected_findings.append("IAM_MFA")

    elif mode == 2:

        bucket["public_block"] = False
        expected_findings.append(
            "S3_BLOCK_DISABLED"
        )

    elif mode == 3:

        roles[1]["statements"].append(
            stmt(
                "s3:GetObject",
                bucket["id"] + "/*",
                "Deny"
            )
        )

    elif mode == 4:

        role["trust"] = []

    elif mode == 5:

        roles[1]["statements"] = []

    elif mode == 6:

        user["restricted"] = True
        expected_findings.append(
            "ANALYSIS_LIMIT"
        )

    elif mode == 7:

        user["statements"][0]["condition"] = {
            "Bool": {
                "aws:MultiFactorAuthPresent": "true"
            }
        }

    elif mode == 8:

        user["statements"].append(
            stmt("s3:*", bucket["id"] + "/*")
        )

        expected_findings.append(
            "IAM_WILDCARD"
        )

    elif mode == 9:

        instances[0]["imdsv1"] = True

        expected_findings.append(
            "EC2_IMDSV1"
        )

    elif mode == 10:

        groups[0]["open_admin"] = True

        expected_findings.append(
            "NETWORK_ADMIN_OPEN"
        )

    elif mode == 11:

        for identity in users[:3]:
            identity["mfa"] = False

        expected_findings.append(
            "IAM_MFA"
        )

    elif mode == 12:

        bucket["criticality"] = 10

    elif mode == 13:

        for resource in buckets[:3]:
            resource["public_block"] = False

        expected_findings.append(
            "S3_BLOCK_DISABLED"
        )

    elif mode == 14:

        role["restricted"] = True

        expected_findings.append(
            "ANALYSIS_LIMIT"
        )

    elif mode == 15:

        # Restrict access to a single storage resource.
        roles[1]["statements"] = [
            stmt(
                "s3:GetObject",
                bucket["id"] + "/*"
            )
        ]

    elif mode == 16:

        user["mfa"] = False
        instances[0]["imdsv1"] = True
        groups[0]["open_admin"] = True

        expected_findings.extend([
            "IAM_MFA",
            "EC2_IMDSV1",
            "NETWORK_ADMIN_OPEN"
        ])

    elif mode == 17:

        user["mfa"] = False

        expected_findings.append(
            "IAM_MFA"
        )

    elif mode == 18:

        bucket["public_block"] = False

        expected_findings.append(
            "S3_BLOCK_DISABLED"
        )

    elif mode == 19:

        groups[0]["open_admin"] = True

        expected_findings.append(
            "NETWORK_ADMIN_OPEN"
        )

    elif mode == 22:
        bucket["public_read"] = True
        bucket["public_block"] = False
        expected_findings.extend(["S3_PUBLIC_READ", "S3_BLOCK_DISABLED"])

    elif mode == 23:
        roles[1]["trust"] = []

    return expected_findings


# ==========================================
# GENERATE ONE CLOUD ENVIRONMENT
# ==========================================

def generate_environment(index):

    rng = random.Random(RANDOM_SEED + index)

    account = str(100000000000 + index)

    mode = index % len(SCENARIOS)

    users = generate_users(
        account,
        rng.randint(5, 20),
        rng
    )

    roles = generate_roles(
        account,
        rng.randint(5, 30)
    )

    buckets = generate_buckets(
        index,
        rng.randint(3, 10),
        rng
    )

    instances = generate_instances(
        index,
        rng.randint(2, 10),
        rng
    )

    groups = generate_security_groups(
        index,
        rng.randint(2, 8)
    )

    assign_permissions(
        users,
        roles,
        buckets,
        rng
    )

    resources = (
        users
        + roles
        + buckets
        + instances
        + groups
    )

    baseline_paths = setup_path_fixture(mode, users, roles, buckets)

    # Save the initial configuration for drift analysis.
    baseline = json.loads(
        json.dumps(resources)
    )

    expected_findings = apply_scenario(
        mode,
        users,
        roles,
        buckets,
        instances,
        groups
    )

    # Labels are authored from the fixture design, not graph traversal.
    blocked_reasons = {
        3: "Explicit deny overrides allow",
        4: "Missing initial role trust",
        5: "Missing storage permission",
        6: "Restricted identity: authorization unresolved",
        7: "Conditional permission: authorization unresolved",
        14: "Restricted role: authorization unresolved",
        23: "Missing intermediate role trust",
    }
    expected_paths = [list(path) for path in baseline_paths]
    blocked_paths = []
    if mode in blocked_reasons:
        blocked_paths = [dict(nodes=path, reason=blocked_reasons[mode],
                              status="unknown" if mode in (6, 7, 14) else "denied")
                         for path in expected_paths]
        expected_paths = []
    if mode == 8:
        expected_paths.append([users[0]["id"], buckets[0]["id"]])
    if mode == 22:
        expected_paths.append(["internet", buckets[0]["id"]])

    environment = {

        "environment_id": f"synthetic-{index:03d}",

        "account_id": account,

        "source": "synthetic",

        "synthetic": True,

        "scenario_id": mode,

        "scenario_name": SCENARIOS[mode],

        "seed": RANDOM_SEED + index,

        "resources": resources,

        "expected_paths": expected_paths,
        "expected_blocked_paths": blocked_paths,
        "ground_truth_method": "Scenario-authored fixture labels; cutoff 5 edges",

        "expected_required_findings": expected_findings,

        "metadata": {

            "iam_users": len(users),

            "iam_roles": len(roles),

            "iam_policy_statements": sum(
                len(resource.get("statements", []))
                for resource in users + roles
            ),

            "s3_buckets": len(buckets),

            "ec2_instances": len(instances),

            "security_groups": len(groups),

            "total_resources": len(resources)
        }
    }

    baseline_snapshot = {

        "environment_id": environment["environment_id"],

        "account_id": account,

        "synthetic": True,

        "snapshot_type": "baseline",

        "resources": baseline,
        "expected_paths": baseline_paths
    }

    return environment, baseline_snapshot


# ==========================================
# SAVE JSON FILE
# ==========================================

def save_json(path, data):

    path.write_text(
        json.dumps(data, indent=2),
        encoding="utf-8"
    )


# ==========================================
# MAIN DATASET GENERATION
# ==========================================

def generate():

    SYNTHETIC_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    BASELINE_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    stale = [p for directory, prefix in ((SYNTHETIC_DIR, "synthetic"), (BASELINE_DIR, "baseline"))
             for p in directory.glob(f"{prefix}_*.json")
             if p.stem.rsplit("_", 1)[-1].isdigit()
             and int(p.stem.rsplit("_", 1)[-1]) >= NUM_ENVIRONMENTS]
    if stale:
        raise RuntimeError("Old generated snapshots found. Move them to a backup folder before regenerating.")

    manifest = []

    scenario_distribution = {
        scenario: 0
        for scenario in SCENARIOS
    }

    totals = {
        "iam_users": 0,
        "iam_roles": 0,
        "iam_policy_statements": 0,
        "s3_buckets": 0,
        "ec2_instances": 0,
        "security_groups": 0,
        "total_resources": 0
    }

    for i in range(NUM_ENVIRONMENTS):

        environment, baseline = (
            generate_environment(i)
        )

        filename = f"synthetic_{i:03d}.json"

        save_json(
            SYNTHETIC_DIR / filename,
            environment
        )

        save_json(
            BASELINE_DIR / f"baseline_{i:03d}.json",
            baseline
        )

        scenario_distribution[
            environment["scenario_name"]
        ] += 1

        for key in totals:

            totals[key] += environment[
                "metadata"
            ][key]

        manifest.append({

            "file": filename,

            "account_id": environment[
                "account_id"
            ],

            "scenario": environment[
                "scenario_name"
            ],

            "expected_path_count": len(environment["expected_paths"]),
            "blocked_path_count": len(environment["expected_blocked_paths"]),
            **environment["metadata"]
        })

    summary = {

        "dataset_name": (
            "CloudSentinel Synthetic Benchmark"
        ),

        "version": "3.0",

        "total_environments": NUM_ENVIRONMENTS,

        "scenario_families": len(SCENARIOS),

        "random_seed": RANDOM_SEED,

        "scenario_distribution": (
            scenario_distribution
        ),

        "resource_totals": totals,

        "environments": manifest
    }

    save_json(
        ROOT / "dataset_manifest.json",
        summary
    )

    print("=" * 55)

    print("CLOUDSENTINEL DATASET GENERATION")

    print("=" * 55)

    print(
        f"Environments generated: {NUM_ENVIRONMENTS}"
    )

    print(
        f"Scenario families: {len(SCENARIOS)}"
    )

    print(
        f"Baseline snapshots: {NUM_ENVIRONMENTS}"
    )

    print("\nRESOURCE DISTRIBUTION")

    for key, value in totals.items():

        print(
            f"{key.replace('_', ' ').title()}: {value}"
        )

    print("\nSCENARIO DISTRIBUTION")

    for scenario, count in (
        scenario_distribution.items()
    ):

        print(f"{scenario}: {count}")

    print(f"\nDataset saved to: {SYNTHETIC_DIR}")

    print("Generation completed successfully!")


if __name__ == "__main__":
    generate()