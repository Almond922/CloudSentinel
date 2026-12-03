"""
Import real, published IAM configurations into CloudSentinel snapshots.

Source: BishopFox/iam-vulnerable (MIT licence) - Terraform code that defines
31 documented AWS IAM privilege-escalation scenarios.
https://github.com/BishopFox/iam-vulnerable

No AWS account is needed: the IAM users, roles, policies and trust policies are
read straight from the Terraform files. Nothing is deployed.

Usage:
    git clone https://github.com/BishopFox/iam-vulnerable
    pip install python-hcl2
    python import_iam_vulnerable.py --src ../iam-vulnerable

Output: data/benchmark/iam_vulnerable/*.json and a manifest.

Ground-truth labels come from the lab's own documentation (the file name names
the escalation technique), NOT from running CloudSentinel.
"""
import argparse
import json
import re
from pathlib import Path

import hcl2

ACCOUNT = "123456789012"
OPERATOR = f"arn:aws:iam::{ACCOUNT}:user/lab-operator"   # = var.aws_assume_role_arn
OUT = Path(__file__).parent / "data" / "benchmark" / "iam_vulnerable"

# Techniques whose escalation CloudSentinel's graph model can represent
# (sts:AssumeRole chains). All others change IAM state (attach/put/create
# policy etc.), which the README lists as not modeled.
MODELED = {"AssumeRole"}

WELL_KNOWN_MANAGED = {
    "arn:aws:iam::aws:policy/AdministratorAccess": [
        {"effect": "Allow", "actions": ["*"], "resources": ["*"]}
    ],
}


def unq(value):
    """hcl2 returns string literals wrapped in quotes."""
    if isinstance(value, str) and len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1]
    return value


def hcl_literal_to_json(text):
    """Convert a Terraform object literal (from jsonencode) to Python data."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':                                   # string literal
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif c.isalpha() or c == "_":                  # identifier / reference
            m = re.match(r"[A-Za-z_][\w\-]*(?:\.[\w\-\[\]\*]+|\[[^\]]*\])*", text[i:])
            tok = m.group(0)
            rest = text[i + len(tok):].lstrip()
            if rest.startswith("=") and not rest.startswith("=="):
                out.append(json.dumps(tok))            # object key
            elif tok in ("true", "false", "null"):
                out.append(tok)
            else:
                out.append(json.dumps("ref:" + tok))   # Terraform reference
            i += len(tok)
        elif c == "=":
            out.append(":")
            i += 1
        else:
            out.append(c)
            i += 1
    cleaned = re.sub(r",\s*([}\]])", r"\1", "".join(out))
    return json.loads(cleaned)


def parse_policy(expr):
    """expr like '${jsonencode({...})}' -> policy dict, or None."""
    if not isinstance(expr, str):
        return None
    m = re.search(r"jsonencode\((.*)\)\}?$", expr.strip(), re.S)
    if not m:
        return None
    try:
        return hcl_literal_to_json(m.group(1))
    except (ValueError, json.JSONDecodeError):
        return None


def as_list(x):
    return x if isinstance(x, list) else ([] if x is None else [x])


def statements_from(policy, resolve):
    out = []
    for st in as_list((policy or {}).get("Statement")):
        s = {
            "effect": st.get("Effect", "Allow"),
            "actions": as_list(st.get("Action")),
            "resources": [resolve(r) for r in as_list(st.get("Resource"))],
        }
        if "Condition" in st:
            s["condition"] = True
        out.append(s)
    return out


def load_tf(path):
    """Return {(type, name): attrs} for one Terraform file."""
    data = hcl2.loads(path.read_text())
    res = {}
    for block in data.get("resource", []):
        for rtype, named in block.items():
            for name, attrs in named.items():
                res[(unq(rtype), unq(name))] = attrs
    return res


def build_snapshot(path):
    res = load_tf(path)
    limitations = []

    def arn_of(kind, name):
        return f"arn:aws:iam::{ACCOUNT}:{kind}/{name}"

    def resolve(value):
        """Resolve a 'ref:...' string or literal into an ARN/string."""
        value = unq(value)
        if not isinstance(value, str) or not value.startswith("ref:"):
            return value
        ref = value[4:]
        if ref.startswith("var.aws_assume_role_arn"):
            return OPERATOR
        m = re.match(r"aws_iam_(user|role)\.([\w\-]+)\.(?:arn|name)", ref)
        if m:
            return arn_of(m.group(1), unq_name(res, m.group(1), m.group(2)))
        return ref

    def ref_name(expr):
        """'${aws_iam_user.x.name}' -> ('user', real name)."""
        m = re.search(r"aws_iam_(user|role|group|policy)\.([\w\-]+)", str(expr))
        return (m.group(1), unq_name(res, m.group(1), m.group(2))) if m else (None, None)

    # --- policies defined in this file
    policies = {}
    for (rtype, name), attrs in res.items():
        if rtype == "aws_iam_policy":
            pol = parse_policy(attrs.get("policy"))
            if pol is None:
                limitations.append(f"Could not parse policy {name}")
            policies[name] = statements_from(pol, resolve)

    def policy_statements(arn_expr):
        expr = str(arn_expr)
        m = re.search(r"aws_iam_policy\.([\w\-]+)", expr)
        if m and m.group(1) in policies:
            return policies[m.group(1)]
        arn = unq(arn_expr)
        if isinstance(arn, str) and arn in WELL_KNOWN_MANAGED:
            return list(WELL_KNOWN_MANAGED[arn])
        limitations.append(f"Managed policy not modeled: {arn}")
        return []

    users, roles, groups = {}, {}, {}
    for (rtype, name), attrs in res.items():
        real = unq(attrs.get("name", name))
        if rtype == "aws_iam_user":
            users[name] = {"id": arn_of("user", real), "type": "user", "name": real,
                           "restricted": False, "statements": [],
                           "entry": True,
                           "entry_reason": "Starting identity of the published lab scenario"}
        elif rtype == "aws_iam_role":
            pol = parse_policy(attrs.get("assume_role_policy"))
            trust = []
            for st in as_list((pol or {}).get("Statement")):
                if st.get("Effect", "Allow") != "Allow":
                    continue
                aws = (st.get("Principal") or {}).get("AWS")
                trust += [resolve(p) for p in as_list(aws)]
                if (st.get("Principal") or {}).get("Service"):
                    limitations.append(f"Role {real} also trusts a service principal (not modeled)")
            roles[name] = {"id": arn_of("role", real), "type": "role", "name": real,
                           "trust": trust, "restricted": False, "statements": []}
        elif rtype == "aws_iam_group":
            groups[name] = {"members": [], "statements": []}

    def target(kind, expr):
        _, tf_name = None, None
        m = re.search(rf"aws_iam_{kind}\.([\w\-]+)", str(expr))
        if not m:
            return None
        return {"user": users, "role": roles, "group": groups}[kind].get(m.group(1))

    for (rtype, name), attrs in res.items():
        if rtype == "aws_iam_user_policy_attachment":
            t = target("user", attrs.get("user"))
            if t is not None:
                t["statements"] += policy_statements(attrs.get("policy_arn"))
        elif rtype == "aws_iam_role_policy_attachment":
            t = target("role", attrs.get("role"))
            if t is not None:
                t["statements"] += policy_statements(attrs.get("policy_arn"))
        elif rtype == "aws_iam_group_policy_attachment":
            t = target("group", attrs.get("group"))
            if t is not None:
                t["statements"] += policy_statements(attrs.get("policy_arn"))
        elif rtype in ("aws_iam_user_policy", "aws_iam_role_policy", "aws_iam_group_policy"):
            kind = rtype.split("_")[2]
            t = target(kind, attrs.get(kind))
            if t is not None:
                t["statements"] += statements_from(parse_policy(attrs.get("policy")), resolve)
        elif rtype in ("aws_iam_group_membership", "aws_iam_user_group_membership"):
            g = target("group", attrs.get("group") or attrs.get("groups"))
            for u in as_list(attrs.get("users") or attrs.get("user")):
                ut = target("user", u)
                if g is not None and ut is not None:
                    g["members"].append(ut)

    for g in groups.values():          # group policies flow to members
        for member in g["members"]:
            member["statements"] += g["statements"]

    # Lab operator: the principal that Terraform trusts (var.aws_assume_role_arn).
    # It is only an entry point; it gets NO extra permissions from us.
    resources = list(users.values()) + list(roles.values())
    if any(OPERATOR in r.get("trust", []) for r in roles.values()):
        resources.append({"id": OPERATOR, "type": "user", "name": "lab-operator",
                          "restricted": False, "statements": [], "entry": True,
                          "entry_reason": "Principal named by var.aws_assume_role_arn in the lab"})

    # Criticality: identities whose policy grants full administrator access.
    for r in resources:
        if r["type"] == "role" and any(
            s["effect"] == "Allow" and "*" in s["actions"] and "*" in s["resources"]
            for s in r["statements"]
        ):
            r["criticality"] = 10
            r["criticality_reason"] = "Policy grants Action * on Resource *"
    return resources, sorted(set(limitations))


def unq_name(res, kind, tf_name):
    attrs = res.get((f"aws_iam_{kind}", tf_name)) or {}
    return unq(attrs.get("name", tf_name))


def expected_chain(resources):
    """Author-labelled ground truth for the AssumeRole scenario: the lab's
    documented chain starting-role -> intermediate-role -> ending-role."""
    by_name = {r["name"]: r["id"] for r in resources}
    chain = [OPERATOR]
    for part in ("starting-role", "intermediate-role", "ending-role"):
        chain += [i for n, i in by_name.items() if n.endswith(part)]
    return chain if len(chain) == 4 else []


def main():
    ap = argparse.ArgumentParser(description="Import IAM Vulnerable Terraform into CloudSentinel snapshots")
    ap.add_argument("--src", required=True, help="path to a clone of BishopFox/iam-vulnerable")
    args = ap.parse_args()
    src = Path(args.src) / "modules" / "free-resources" / "privesc-paths"
    OUT.mkdir(parents=True, exist_ok=True)
    for old in OUT.glob("*.json"):
        old.unlink()

    manifest = []
    for tf in sorted(src.glob("privesc*.tf")):
        technique = re.sub(r"^privesc\d*-?", "", tf.stem)
        try:
            resources, limits = build_snapshot(tf)
        except Exception as exc:          # keep going; report skipped files
            manifest.append({"file": tf.name, "skipped": True, "reason": repr(exc)[:200]})
            continue
        modeled = technique in MODELED
        expected = [expected_chain(resources)] if modeled and expected_chain(resources) else []
        snap = {
            "environment_id": f"iamv-{tf.stem}",
            "source": "BishopFox/iam-vulnerable (real published Terraform)",
            "synthetic": False,
            "real_source": True,
            "scenario_name": tf.stem,
            "documented_technique": technique,
            "documented_privesc": True,
            "modeled_by_cloudsentinel": modeled,
            "ground_truth_method": "Lab documentation: scenario is a published privilege-escalation path; "
                                   "expected_paths lists only paths CloudSentinel's model can represent",
            "resources": resources,
            "expected_paths": expected,
            "limitations": limits,
        }
        out_file = OUT / f"{tf.stem}.json"
        out_file.write_text(json.dumps(snap, indent=2))
        manifest.append({"file": out_file.name, "technique": technique, "modeled": modeled,
                         "resources": len(resources), "expected_paths": len(expected)})

    (OUT / "manifest.json").write_text(json.dumps(
        {"source": "https://github.com/BishopFox/iam-vulnerable", "scenarios": manifest}, indent=2))
    ok = [m for m in manifest if not m.get("skipped")]
    print(f"Imported {len(ok)} scenarios, skipped {len(manifest) - len(ok)}")
    for m in manifest:
        if m.get("skipped"):
            print("  skipped", m["file"], m["reason"])


if __name__ == "__main__":
    main()
