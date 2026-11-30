"""The `fugacity` command line tool.

    fugacity verify session.jsonl
    fugacity verify session.jsonl --profile declared_profile.json

Prints pass or fail for each check in spec 3.04. Exit codes:
0 = every check passed, 1 = a check failed, 2 = the file could not be read.

The same commands work as `python -m fugacity verify ...` without
installing the package.
"""

from __future__ import annotations

import argparse
import json
import sys

from .profile import Profile, ProfileError
from .verify import format_report, verify_file


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="fugacity", description="Agent Flight Recorder tools.")
    commands = parser.add_subparsers(dest="command", required=True)

    verify = commands.add_parser("verify", help="check that a session file has not been altered (spec 3.04)")
    verify.add_argument("file", help="the session .jsonl file to check")
    verify.add_argument("--profile", help="the separately declared profile (JSON) the session should have used")

    args = parser.parse_args(argv)

    declared = None
    if args.profile:
        try:
            with open(args.profile, encoding="utf-8") as f:
                declared = Profile.from_dict(json.load(f))
        except (OSError, ValueError, KeyError, TypeError, ProfileError) as exc:
            print(f"fugacity: cannot read the declared profile {args.profile}: {exc}", file=sys.stderr)
            return 2

    try:
        report = verify_file(args.file, declared_profile=declared)
    except OSError as exc:
        print(f"fugacity: cannot read {args.file}: {exc}", file=sys.stderr)
        return 2

    print(format_report(report))
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
