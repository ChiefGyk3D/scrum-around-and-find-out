# SPDX-License-Identifier: Apache-2.0
"""Run the approval broker with inherited activation sockets."""

import os
import sys

from safo import output
from safo.approvalbroker.server import main

if __name__ == "__main__":
    if "LISTEN_FDS" not in os.environ:
        output.write(sys.stderr, "socket activation required")
        raise SystemExit(2)
    raise SystemExit(main())
