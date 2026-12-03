import argparse
import json
import re

from pathlib import Path

from cloudsentinel.collector import collect


OUTPUT_DIR = (

    Path(__file__).parent

    / "data"

    / "benchmark"

    / "cloudgoat"
)


def main():

    parser = argparse.ArgumentParser(

        description=(
            "CloudSentinel CloudGoat Dataset Collector"
        )
    )

    parser.add_argument(
        "--profile",
        required=True
    )

    parser.add_argument(
        "--region",
        default="ap-south-1"
    )

    parser.add_argument(
        "--regions",
        nargs="+"
    )

    parser.add_argument(
        "--scenario",
        required=True
    )

    parser.add_argument(
        "--run-id",
        required=True,
        type=int
    )

    parser.add_argument(
        "--authorized-lab",
        action="store_true"
    )

    args = parser.parse_args()

    if not args.authorized_lab:

        parser.error(
            "Use only an authorized isolated AWS lab."
        )

    if not re.fullmatch(
        r"[A-Za-z0-9_-]+",
        args.scenario
    ):

        parser.error(
            "Invalid scenario name."
        )

    OUTPUT_DIR.mkdir(

        parents=True,

        exist_ok=True
    )

    filename = (

        f"cloudgoat_{args.scenario}_"

        f"{args.run_id:03d}.json"
    )

    output_file = OUTPUT_DIR / filename

    if output_file.exists():

        raise FileExistsError(

            f"Snapshot already exists: {output_file}"
        )

    snapshot = collect(

        profile=args.profile,

        region=args.region,

        regions=args.regions,

        source="cloudgoat",

        scenario=args.scenario,

        run_id=args.run_id
    )

    snapshot["environment_id"] = (

        f"cloudgoat-{args.scenario}-{args.run_id:03d}"
    )

    # Check for identical collected snapshots.

    fingerprint = snapshot["metadata"][
        "fingerprint"
    ]

    for existing in OUTPUT_DIR.glob(
        "cloudgoat_*.json"
    ):

        previous = json.loads(

            existing.read_text(
                encoding="utf-8"
            )
        )

        if previous.get(
            "metadata", {}
        ).get("fingerprint") == fingerprint:

            raise ValueError(

                f"Duplicate snapshot: {existing.name}"
            )

    output_file.write_text(

        json.dumps(
            snapshot,
            indent=2,
            default=str
        ),

        encoding="utf-8"
    )

    print("\n" + "=" * 50)

    print("CLOUDGOAT DATASET COLLECTION")

    print("=" * 50)

    print(
        f"Scenario: {args.scenario}"
    )

    print(
        f"Run ID: {args.run_id}"
    )

    print(
        f"Saved to: {output_file}"
    )

    print("\nResource distribution:")

    for key, value in snapshot[
        "metadata"
    ]["resource_counts"].items():

        print(f"{key}: {value}")

    print("\nCollection status:")

    print(
        snapshot["metadata"]["collection_status"]
    )

    print("\nGround truth: Pending review")

    count = len(

        list(
            OUTPUT_DIR.glob("cloudgoat_*.json")
        )
    )

    print(
        f"\nCollected snapshots: {count}/40"
    )


if __name__ == "__main__":

    main()