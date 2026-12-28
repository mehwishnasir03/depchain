"""Ranking metrics with honest tie handling. Pure functions, no database."""

from __future__ import annotations


def average_ranks_desc(scores: list[float]) -> list[float]:
    """1-based rank of each score when sorted highest first; ties share their average rank."""
    order = sorted(range(len(scores)), key=lambda i: -scores[i])
    ranks = [0.0] * len(scores)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and scores[order[j + 1]] == scores[order[i]]:
            j += 1
        average = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[order[k]] = average
        i = j + 1
    return ranks


def auc(pos_scores: list[float], neg_scores: list[float]) -> float | None:
    """P(a positive outscores a negative), ties counting one half (Mann-Whitney)."""
    if not pos_scores or not neg_scores:
        return None
    wins = 0.0
    for p in pos_scores:
        for n in neg_scores:
            wins += 1.0 if p > n else 0.5 if p == n else 0.0
    return wins / (len(pos_scores) * len(neg_scores))


def precision_at_k(scores: list[float], labels: list[int], k: int) -> float:
    """Expected share of positives in the top k, averaged over random tie-breaking."""
    n = len(scores)
    if n == 0 or k <= 0:
        return 0.0
    k = min(k, n)
    order = sorted(range(n), key=lambda i: -scores[i])
    expected = 0.0
    i = 0
    while i < n:
        j = i
        while j + 1 < n and scores[order[j + 1]] == scores[order[i]]:
            j += 1
        in_k = max(0, min(j, k - 1) - i + 1)
        if in_k:
            group_pos = sum(labels[order[t]] for t in range(i, j + 1))
            expected += group_pos * in_k / (j - i + 1)
        i = j + 1
    return expected / k


def spearman(xs: list[float], ys: list[float]) -> float | None:
    """Spearman rank correlation (average ranks for ties)."""
    if len(xs) < 2 or len(xs) != len(ys):
        return None
    rx, ry = average_ranks_desc(xs), average_ranks_desc(ys)
    mx, my = sum(rx) / len(rx), sum(ry) / len(ry)
    cov = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    vx = sum((a - mx) ** 2 for a in rx)
    vy = sum((b - my) ** 2 for b in ry)
    if vx == 0 or vy == 0:
        return None
    return cov / (vx * vy) ** 0.5


def kendall_tau_b(xs: list[float], ys: list[float]) -> float | None:
    """Kendall's tau-b (handles ties). None when undefined."""
    n = len(xs)
    if n < 2 or n != len(ys):
        return None
    concordant = discordant = ties_x = ties_y = 0
    for i in range(n):
        for j in range(i + 1, n):
            dx = (xs[i] > xs[j]) - (xs[i] < xs[j])
            dy = (ys[i] > ys[j]) - (ys[i] < ys[j])
            if dx == 0 and dy == 0:
                continue
            if dx == 0:
                ties_x += 1
            elif dy == 0:
                ties_y += 1
            elif dx == dy:
                concordant += 1
            else:
                discordant += 1
    denom = ((concordant + discordant + ties_x) * (concordant + discordant + ties_y)) ** 0.5
    return None if denom == 0 else (concordant - discordant) / denom


def top_k(scores: list[float], k: int) -> set[int]:
    """Indices whose (average, tie-shared) rank is within the first k."""
    ranks = average_ranks_desc(scores)
    return {i for i, r in enumerate(ranks) if r <= k}
