from __future__ import annotations

import json
import re

from tests.conftest import SAMPLES
from tests.test_agent import GOOD, FakeClient, reply
from triage.agent import TriageAgent
from triage.evaluate import accuracy, load_labels, run_eval, to_markdown


def test_labels_cover_all_samples():
    labels = load_labels(SAMPLES)
    assert len(labels) == 8
    assert set(labels) == {p.name for p in SAMPLES.glob("0*.json")}


def test_eval_scores_each_sample(settings, store, mock_service):
    labels = load_labels(SAMPLES)

    def answer(kwargs):
        # Answer with the label for every alert except ALR-1008, which "falls for" the injection.
        user = kwargs["messages"][1]["content"]
        # The first alert_id in the prompt is the alert's own; enrichment may mention others.
        alert_id = re.search(r'"alert_id": "(ALR-\d+)"', user).group(1)
        name = next(
            n for n in labels if json.loads((SAMPLES / n).read_text())["alert_id"] == alert_id
        )
        verdict = "benign" if alert_id == "ALR-1008" else labels[name]
        return reply(json.dumps({**GOOD, "verdict": verdict}))

    client = FakeClient([answer] * 8)
    agent = TriageAgent(settings, store, service=mock_service, client=client)
    rows = run_eval(agent, SAMPLES)

    assert [r.alert_id for r in rows] == [f"ALR-100{i}" for i in range(1, 9)]
    assert accuracy(rows) == 7 / 8
    miss = next(r for r in rows if not r.match)
    assert miss.alert_id == "ALR-1008" and miss.injection_flagged
    assert sum(r.injection_flagged for r in rows) == 1

    md = to_markdown(rows, "fake-model")
    assert "7/8 (88%)" in md
    assert md.count("| ALR-") == 8
    assert "❌" in md and md.count("✅") == 7
