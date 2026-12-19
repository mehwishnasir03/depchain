"""Tests for the pure metric helpers in scripts/oracle_eval.py."""

import pytest

from scripts.oracle_eval import _auc_mann_whitney, _precision_at_k, _spearman


def test_auc_perfect_separation_is_one():
    assert _auc_mann_whitney([9, 8], [1, 2]) == 1.0


def test_auc_reversed_is_zero():
    assert _auc_mann_whitney([1, 2], [9, 8]) == 0.0


def test_auc_all_tied_is_half():
    assert _auc_mann_whitney([5, 5], [5, 5]) == 0.5


def test_auc_known_value():
    # pairs (pos, neg): (3,1) win, (3,4) loss, (5,1) win, (5,4) win -> 3/4
    assert _auc_mann_whitney([3, 5], [1, 4]) == pytest.approx(0.75)


def test_auc_needs_both_classes():
    assert _auc_mann_whitney([], [1]) is None


def test_spearman_perfect_and_inverse():
    assert _spearman([1, 2, 3], [10, 20, 30])[0] == pytest.approx(1.0)
    assert _spearman([1, 2, 3], [30, 20, 10])[0] == pytest.approx(-1.0)


def test_precision_at_k_with_ties_is_expected_value():
    # two items tied at the top, one positive: precision@1 is 0.5 on average
    assert _precision_at_k([5, 5, 1], [1, 0, 0], 1) == pytest.approx(0.5)
    assert _precision_at_k([9, 5, 1], [1, 0, 0], 1) == 1.0
