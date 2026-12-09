"""Simple policies the learned policy is measured against."""

from __future__ import annotations

import random

from .base import DecisionContext, in_action_order

RULE_ORDER = ("remove_unused", "suppress", "bump_min_same_major", "bump_min_fix", "bump_latest")


class RandomPolicy:
    name = "random"

    def __init__(self, seed: int = 0) -> None:
        self.rng = random.Random(seed)

    def rank(self, ctx: DecisionContext, valid: list[str]) -> list[str]:
        order = list(valid)
        self.rng.shuffle(order)
        return order

    def update(self, ctx: DecisionContext, action: str, reward: float) -> None:
        pass


class AlwaysPolicy:
    """Always try one action first (or the candidate it was merged into); the rest in the default order."""

    def __init__(self, action: str) -> None:
        self.action = action
        self.name = f"always:{action}"

    def rank(self, ctx: DecisionContext, valid: list[str]) -> list[str]:
        first = ctx.provider(self.action)
        rest = in_action_order([a for a in valid if a != first])
        return ([first] if first in valid else []) + rest

    def update(self, ctx: DecisionContext, action: str, reward: float) -> None:
        pass


class RulePolicy:
    """Hand-written rule: remove or suppress what is not used, else the smallest fixing upgrade."""

    name = "rule"

    def rank(self, ctx: DecisionContext, valid: list[str]) -> list[str]:
        return sorted(valid, key=RULE_ORDER.index)

    def update(self, ctx: DecisionContext, action: str, reward: float) -> None:
        pass
