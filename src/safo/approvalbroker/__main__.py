# SPDX-License-Identifier: Apache-2.0
"""Run the approval broker with inherited activation sockets."""

import os
import sys

from safo.approvalbroker.server import main

if "LISTEN_FDS" not in os.environ:
    print("socket activation required", file=sys.stderr)
    raise SystemExit(2)

raise SystemExit(main())
