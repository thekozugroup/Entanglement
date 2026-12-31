# metric-logprob-kl

A **`SemanticEquivalent` metric** (spec §7.5) for LLM outputs that carry
per-token log probabilities: the **symmetrised Kullback-Leibler divergence**,
averaged over token positions.

* Implements `entangle:integrity/metric@0.1.0` — `compare(a, b) -> f64` — in
  the `metric-plugin` world. Not a `run` plugin.
* **Tier 2**, `runtime = "wasm"`, no capabilities. Runs only on the submitter,
  once per replica pair.

## Input

Each replica output is a UTF-8 JSON array with one object per token position.
The object maps the tokens the model lists at that position (the chosen token
and any alternatives) to their **natural** log probabilities:

```json
[{"the": -0.1, "a": -2.5}, {"cat": -0.3}]
```

A logprob is finite and at most 0. A position lists at least one token, no
token twice, and probabilities that add up to at most 1.001. The workload has
to produce this form itself; other layouts of logprobs are not read. An output
is limited to 4 MiB.

## Distance

For each position, both sides are turned into distributions over the same
bins: one for each token that either side lists, and one for the mass a side
does not list (`1 - sum`, not below 0). A token a side does not list has
probability 0, with one exception for truncated lists.

The exception: both sides list the same number of tokens, at least 2, and all
but one of them are the same. Each side then gets a probability for the token
that only the other side lists: the other side's probability, but no more than
the smallest probability the side itself lists, and no more than its unlisted
mass. That amount is taken out of its unlisted bin.

Every bin is raised to at least `1e-10` and the bins are scaled to add up to 1.
Then

```text
position(p, q) = (KL(p || q) + KL(q || p)) / 2      (natural log)
d(a, b)        = mean of position over all positions
```

`d` is 0 for equal distributions and at most about 23. It is `+inf` (never
agrees) when an output does not parse or the two have different numbers of
positions. Positions are matched by index, so two answers that diverge at one
token are compared with unrelated tokens after it. The result is never `NaN`
or negative and is not rounded.

The computation uses IEEE binary64 arithmetic and the `libm` crate for `exp`
and `log`, so it is the same on every machine.

A threshold around `0.1` accepts small numerical differences between replicas
of one model; tune it for the workload.

With top-k lists, a rounding difference can swap the last listed token for the
next one. The exception above covers one such swap per position. It does not
cover two or more swapped tokens, lists of different lengths (for example a
sampled token outside the top k on one side only) or `k = 1`. A token that is
then listed on one side only is compared with `1e-10`, and one such position
can cost several units, which is enough to exceed the threshold for the whole
output. List enough alternatives that this is rare, and list the same number on
every replica.

The exception cannot tell a rounding swap from a replica that made up one token
with a probability near the end of the list.

## Tests

`cargo test` runs the parser and the math natively (`src/kl.rs`). The expected
values come from `testdata/reference.py` (numpy and scipy).
