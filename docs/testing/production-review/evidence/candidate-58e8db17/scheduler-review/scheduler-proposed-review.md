# Independent review of conditional scheduler inventory feedback

Independent QA (/root/independent_qa), December 1, 2026. Frozen affected base `3a2a1cbff77ef81be0c55533b10e33deae0da6af`. Proposed patch SHA-256 `3c15807226c7e89e245f66de33fe3416bbe013a54a0ac71b4dda2bda99d4c26e`.

The base source repeatedly selects the same worker despite receiving a typed PluginNotLoaded rejection and having a healthy trusted alternate. QA inspected the failing QUIC regression, the implementation diff and the green QUIC and worker-pool tests. The candidate evidence directory retains the test-only reproduction against the frozen implementation.

The proposed dispatcher forwards the original rejection and updates the selected worker's one-shot inventory before any subsequent independent request. It does not re-execute the rejected task. The typed rejection comes from the remote endpoint selected for that call. Peer identity, that entry's reservation counter and its authenticated inventory revision are checked under the pool write lock. New authenticated reports or replacement entries therefore take precedence over an older refusal. Other plugin IDs, versions, separate streaming inventory and in-flight accounting remain intact.

The two-worker QUIC case confirms the alternate receives the next request and a fresh authenticated report makes the reloaded preferred worker eligible again. The race unit test covers stale feedback across both refresh and removal/reinsertion. This disposition specifically covers one-shot jobs placed using current authenticated capability reports; it establishes no physical-network or production-matrix result.

Approved for the bounded proposed change. The base candidate retains its observed scheduling defect.
