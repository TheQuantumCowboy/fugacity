"""The `fugacity` command line tool.

    fugacity verify session.jsonl
    fugacity verify session.jsonl --profile declared_profile.json
    fugacity verify session.jsonl --expect-head sha256:...

Prints pass or fail for each check in spec 3.04. Exit codes:
0 = every check passed, 1 = a check failed, 2 = the file could not be read.

The same commands work as `python -m fugacity verify ...` without
installing the package.
"""

from __future__ import annotations

import argparse
import json
import sys

from .formats import is_hash
from .profile import Profile, ProfileError
from .verify import format_report, verify_file


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="fugacity", description="Agent Flight Recorder tools.")
    commands = parser.add_subparsers(dest="command", required=True)

    verify = commands.add_parser("verify", help="check that a session file has not been altered (spec 3.04)")
    verify.add_argument("file", help="the session .jsonl file to check")
    verify.add_argument("--profile", help="the separately declared profile (JSON) the session should have used")
    verify.add_argument("--expect-head", metavar="HASH",
                        help="the head hash saved when the session ended (sha256:...); "
                             "fails if the file no longer ends at it")

    args = parser.parse_args(argv)

    if args.expect_head is not None and not is_hash(args.expect_head):
        print("fugacity: --expect-head must look like sha256:<64 hex characters>", file=sys.stderr)
        return 2

    declared = None
    if args.profile:
        try:
            with open(args.profile, encoding="utf-8") as f:
                declared = Profile.from_dict(json.load(f))
        except (OSError, ValueError, KeyError, TypeError, ProfileError) as exc:
            print(f"fugacity: cannot read the declared profile {args.profile}: {exc}", file=sys.stderr)
            return 2

    try:
        report = verify_file(args.file, declared_profile=declared, expected_head=args.expect_head)
    except OSError as exc:
        print(f"fugacity: cannot read {args.file}: {exc}", file=sys.stderr)
        return 2

    print(format_report(report))
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
