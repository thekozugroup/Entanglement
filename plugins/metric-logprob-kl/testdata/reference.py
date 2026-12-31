#!/usr/bin/env python3
"""Reference values for the tests in src/kl.rs. Needs numpy and scipy."""
import numpy as np
from scipy.special import rel_entr

FLOOR = 1e-10


def position(a, b):
    tokens = sorted(set(a) | set(b))
    # Two lists of the same length, at least 2, that differ in one token.
    swap = len(a) == len(b) >= 2 and len(set(a) - set(b)) == 1

    def dist(side, other):
        prob = {t: np.exp(v) for t, v in side.items()}
        rest = max(0.0, 1.0 - sum(prob.values()))
        if swap:
            (token,) = set(other) - set(side)
            prob[token] = min(np.exp(other[token]), min(prob.values()), rest)
            rest -= prob[token]
        p = np.maximum(np.array([prob.get(t, 0.0) for t in tokens] + [rest]), FLOOR)
        return p / p.sum()

    p, q = dist(a, b), dist(b, a)
    return 0.5 * (rel_entr(p, q).sum() + rel_entr(q, p).sum())


def show(name, a, b):
    print(f"{name:<10} {np.mean([position(x, y) for x, y in zip(a, b)]):.15f}")


a = [{"the": -0.1, "a": -2.5}]
show("close", a, [{"the": -0.2, "a": -2.0}])
show("swapped", a, [{"the": -0.1, "one": -3.0}])
show("disjoint", [{"yes": -0.01}], [{"no": -0.01}])
show("two", a + [{"cat": -0.5, "dog": -1.2}], a + [{"cat": -1.2, "dog": -0.5}])
show("not_listed", a, [{"the": -0.1, "one": -3.0, "two": -6.0}])
# A rounding difference decides which of "b" and "c" is the second entry.
show(
    "near_tie",
    [{"a": np.log(0.3), "b": np.log(0.2001)}],
    [{"a": np.log(0.30001), "c": np.log(0.2002)}],
)
# The swapped tokens are far above the end of the other list.
show(
    "far_swap",
    [{"the": np.log(0.5), "x": np.log(0.1)}],
    [{"the": np.log(0.1), "y": np.log(0.5)}],
)
