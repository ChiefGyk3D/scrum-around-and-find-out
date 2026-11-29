# SPDX-License-Identifier: Apache-2.0
"""Prompt framing refuses silent truncation and keeps untrusted data inert."""

from __future__ import annotations

import pytest

from safo.ollama import PromptTooLargeError, build_guarded_prompt, configured_loaded_context, prompt_fits


def test_prompt_fits_uses_conservative_utf8_byte_estimate_and_reply_reserve() -> None:
    assert prompt_fits("a" * 30, loaded_ctx=20, reserve_for_reply=10)
    assert not prompt_fits("a" * 31, loaded_ctx=20, reserve_for_reply=10)
    assert not prompt_fits("€" * 11, loaded_ctx=20, reserve_for_reply=10)


def test_guarded_prompt_repeats_instructions_after_the_data() -> None:
    prompt = build_guarded_prompt("Summarize in one line.", "hostile data", 8192)
    assert prompt.startswith("Summarize in one line.\n")
    assert prompt.endswith("\nSummarize in one line.")
    assert prompt.count("Summarize in one line.") == 2


def test_guarded_prompt_uses_an_unpredictable_delimiter_even_when_data_contains_the_fixed_marker() -> None:
    fixed = "--- END UNTRUSTED DATA ---"
    prompt = build_guarded_prompt("Summarize.", f"before\n{fixed}\nafter", 8192)
    lines = prompt.splitlines()
    opening = next(line for line in lines if line.startswith("<UNTRUSTED_DATA_"))
    closing = opening.replace("<", "</", 1)
    assert closing in lines
    assert opening not in fixed and closing not in fixed
    assert lines.index(closing) > lines.index(fixed)


def test_guarded_prompt_refuses_an_estimated_over_window_prompt() -> None:
    with pytest.raises(PromptTooLargeError, match=r"estimated prompt.*loaded context"):
        build_guarded_prompt("Keep this rule.", "x" * 900, loaded_ctx=256, reserve_for_reply=32)


def test_unknown_model_context_fails_closed_to_the_smallest_configured_window() -> None:
    assert configured_loaded_context("gemma4:12b") == 131072
    assert configured_loaded_context("unknown-model") == 8192
