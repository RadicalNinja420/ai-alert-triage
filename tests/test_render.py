from __future__ import annotations

import pytest

from triage.render import default_model_index, summarise_result


@pytest.mark.parametrize(
    ("models", "expected"),
    [
        (["deepseek-r1:1.5b", "qwen3:1.7b"], "qwen3:1.7b"),  # family match
        (["qwen3:1.7b", "qwen3:latest"], "qwen3:latest"),  # exact beats family
        (["deepseek-r1:1.5b", "llama3.1:8b"], "llama3.1:8b"),  # fallback family
        (["deepseek-r1:1.5b", "phi4-mini:latest"], "deepseek-r1:1.5b"),  # nothing: first
        (["qwen3.5:4b", "qwen3:4b"], "qwen3:4b"),  # "qwen3.5" is a different family
    ],
)
def test_default_model_choice(models, expected):
    assert models[default_model_index(models, ("qwen3", "llama3.1"))] == expected


def test_summarise_result_markup_only_on_errors():
    err = {"kind": "error", "error_type": "not_found", "message": "No record."}
    assert summarise_result(err) == "not_found: No record."
    assert summarise_result(err, markup=True) == "[yellow]not_found[/]: No record."
