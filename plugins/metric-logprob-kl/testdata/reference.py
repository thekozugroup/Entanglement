#!/usr/bin/env python3
"""Reference values for the tests in src/kl.rs. Needs numpy and scipy."""
import numpy as np
from scipy.special import rel_entr

FLOOR = 1e-10


def position(a, b):
    tokens = sorted(set(a) | set(b))

    def dist(side):
        listed = [np.exp(side[t]) if t in side else 0.0 for t in tokens]
        rest = max(0.0, 1.0 - sum(np.exp(v) for v in side.values()))
        p = np.maximum(np.array(listed + [rest]), FLOOR)
        return p / p.sum()

    p, q = dist(a), dist(b)
    return 0.5 * (rel_entr(p, q).sum() + rel_entr(q, p).sum())


def show(name, a, b):
    print(f"{name:<10} {np.mean([position(x, y) for x, y in zip(a, b)]):.15f}")


a = [{"the": -0.1, "a": -2.5}]
show("close", a, [{"the": -0.2, "a": -2.0}])
show("unshared", a, [{"the": -0.1, "one": -3.0}])
show("disjoint", [{"yes": -0.01}], [{"no": -0.01}])
show("two", a + [{"cat": -0.5, "dog": -1.2}], a + [{"cat": -1.2, "dog": -0.5}])
