# SPDX-License-Identifier: Apache-2.0
"""Canonical approval requests reject ambiguous input."""

import pytest

from safo.approvalbroker.canonical import Refusal, _parse_value


@pytest.mark.parametrize(
    ("body", "accepted"),
    [
        (b'{"a":1,"b":2}', True),
        (rb'{"a":"\/"}', False),
        (rb'{"a":"\u000A"}', False),
        (rb'{"a":"\u000a"}', False),
        ('{"a":"😀"}'.encode(), True),
        (rb'{"a":"\ud83d\ude00"}', False),
        (rb'{"a":"e\u0301"}', False),
        (rb'{"a":"\u202e"}', False),
        (rb'{"a":"\u200b"}', False),
        (b'{"a":{"b":1,"a":2}}', False),
        (b'{"a":9007199254740992}', True),
        (b'{"a":-9007199254740992}', True),
        (b'{"a":9007199254740993}', False),
        (b'{"a":01}', False),
        (b'{"a":{"b":1,"b":2}}', False),
        (b'{"a":-0}', False),
    ],
)
def test_vectors(body: bytes, accepted: bool) -> None:
    if accepted:
        _parse_value(body)
    else:
        with pytest.raises(Refusal):
            _parse_value(body)
