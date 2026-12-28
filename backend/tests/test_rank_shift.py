"""RQ3 rank-shift analysis (pure parts)."""

import pytest

from app.validation import metrics, rank_shift


def test_kendall_and_top_k():
    assert metrics.kendall_tau_b([1, 2, 3], [1, 2, 3]) == pytest.approx(1.0)
    assert metrics.kendall_tau_b([1, 2, 3], [3, 2, 1]) == pytest.approx(-1.0)
    assert metrics.kendall_tau_b([1, 1], [1, 1]) is None
    assert metrics.top_k([9, 5, 5, 1], 2) == {0}            # the tie at ranks 2-3 sits at 2.5
    assert metrics.top_k([9, 5, 5, 1], 3) == {0, 1, 2}


def _e(key, final, sev, cvss=None, epss=None, role=None, product=0.0):
    return {"package_name": f"p-{key}", "version": "1", "advisory_key": key, "final_score": final,
            "cvss_only_score": sev, "cvss_score": cvss, "epss_score": epss, "context_known": role is not None,
            "role_contributions": [{"role": role, "product": product}] if role else []}


def test_node_context_promotes_and_demotes():
    entries = [
        _e("A", 9.0, 7.0, cvss=9.8, epss=0.9, role="cli_tooling", product=0.1),   # severe, CLI only
        _e("B", 8.0, 6.0, cvss=7.5, epss=0.1, role="consensus", product=1.0),     # medium, on consensus
        _e("C", 5.0, 6.5, cvss=8.0, epss=0.5, role="other", product=0.2),
        _e("D", 4.0, 4.0, cvss=None, epss=None),
    ]
    entries[0]["final_score"] = 5.5   # CLI-only lowered by context
    r = rank_shift.compare_orders(entries)
    sev = r["baselines"]["severity_only"]
    assert sev["n"] == 4 and sev["spearman"] < 1.0
    assert sev["promoted"][0]["advisory_key"] == "B" and sev["promoted"][0]["main_role"]["role"] == "consensus"
    assert sev["demoted"][0]["advisory_key"] == "A"
    assert r["baselines"]["cvss"]["n"] == 3 and r["baselines"]["epss"]["n"] == 3


def test_identical_orders_give_full_agreement():
    entries = [_e(k, v, v, cvss=v) for k, v in (("A", 9), ("B", 7), ("C", 5))]
    r = rank_shift.compare_orders(entries)
    assert r["baselines"]["severity_only"]["spearman"] == pytest.approx(1.0)
    assert r["baselines"]["severity_only"]["promoted"] == []
    assert r["baselines"]["epss"]["n"] == 0


def test_api_404(client):
    assert client.get("/scans/999999/validation/rank-shift").status_code == 404
