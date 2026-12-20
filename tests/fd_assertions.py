# SPDX-License-Identifier: Apache-2.0
"""Bounded checks for descriptors belonging to a test directory."""

import gc
import os
import stat
import time
from collections import Counter
from pathlib import Path


def descriptor_targets() -> Counter[tuple[str, bool]]:
    targets: Counter[tuple[str, bool]] = Counter()
    for name in os.listdir("/proc/self/fd"):
        path = f"/proc/self/fd/{name}"
        try:
            target = os.readlink(path)
            regular = stat.S_ISREG(os.stat(path).st_mode)
        except FileNotFoundError:
            continue
        if target == "/proc/self/fd":
            continue
        targets[(target, regular)] += 1
    return targets


def descriptors_settle(before: Counter[tuple[str, bool]], root: Path) -> bool:
    gc.collect()
    deadline = time.monotonic() + 2
    prefix = str(root) + os.sep

    def owned(target: str) -> bool:
        return target == str(root) or target.startswith(prefix)

    while True:
        after = descriptor_targets()
        new = after - before
        no_new = not any(owned(target) for target, _ in new)
        old_files = sum(count for (target, regular), count in before.items() if regular and owned(target))
        new_files = sum(count for (target, regular), count in after.items() if regular and owned(target))
        if no_new and old_files == new_files:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.02)
