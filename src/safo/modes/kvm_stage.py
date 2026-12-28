# SPDX-License-Identifier: Apache-2.0
"""kvm-stage: enable, disable, or inspect a toggleable KVM staging directory.

Passing `--apply` invokes system `sudo` directly (governed by workstation sudo policy, not an
owner authorization gate). Without `--apply`, commands are printed for manual execution.
"""

from __future__ import annotations

import argparse

from safo import kvm_stage
from safo.context import LocalContext
from safo.modes import LocalMode, register_local


def _add_common_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--dir",
        dest="stage_dir",
        default="",
        help=(
            "staging directory under --images-root "
            "(default: state file, $SAFO_KVM_STAGE_DIR, or <images-root>/safo-stage)"
        ),
    )
    parser.add_argument(
        "--images-root",
        default="",
        help=f"libvirt images root directory (default: $SAFO_KVM_IMAGES_ROOT or {kvm_stage.DEFAULT_IMAGES_ROOT})",
    )
    parser.add_argument(
        "--group",
        default="",
        help=f"POSIX group for the staging directory (default: $SAFO_KVM_STAGE_GROUP or {kvm_stage.DEFAULT_GROUP})",
    )
    parser.add_argument(
        "--state-file",
        default="",
        help="state JSON file path (default: ~/.local/state/safo/kvm-stage.json)",
    )


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    sub = parser.add_subparsers(dest="action", required=True)

    enable = sub.add_parser("enable", help="enable (or print copy-paste sudo command for) KVM staging directory")
    _add_common_options(enable)
    enable.add_argument(
        "--apply",
        action="store_true",
        help=(
            "invoke system sudo directly (governed by workstation sudo policy, not an owner auth gate) "
            "instead of only printing the copy-paste command"
        ),
    )

    disable = sub.add_parser("disable", help="disable (or print copy-paste sudo command for) KVM staging directory")
    _add_common_options(disable)
    disable.add_argument(
        "--apply",
        action="store_true",
        help=(
            "invoke system sudo directly (governed by workstation sudo policy, not an owner auth gate) "
            "instead of only printing the copy-paste command"
        ),
    )

    status = sub.add_parser("status", help="verify live directory permissions and state file (fail-closed)")
    _add_common_options(status)


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    common = {
        "stage_dir": args.stage_dir or None,
        "images_root": args.images_root or None,
        "group": args.group or None,
        "state_file": args.state_file or None,
    }
    if args.action == "enable":
        result = kvm_stage.run_enable(
            ctx.env,
            **common,
            apply=bool(args.apply),
            dry_run=ctx.dry_run,
            now=ctx.now,
            runner=ctx.run,
        )
    elif args.action == "disable":
        result = kvm_stage.run_disable(
            ctx.env,
            **common,
            apply=bool(args.apply),
            dry_run=ctx.dry_run,
            now=ctx.now,
            runner=ctx.run,
        )
    else:
        result = kvm_stage.run_status(ctx.env, **common)

    for line in result.lines:
        ctx.say(line)
    return result.exit_code


register_local(
    LocalMode(
        "kvm-stage",
        "toggle and verify a KVM staging directory with fail-closed stat checks",
        add_arguments,
        run,
    )
)
