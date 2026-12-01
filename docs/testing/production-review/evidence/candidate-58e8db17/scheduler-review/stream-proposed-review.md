# Independent review of the proposed stream-capacity change

Independent QA (/root/independent_qa), December 1, 2026. Frozen affected revision `3a2a1cbff77ef81be0c55533b10e33deae0da6af`. Stream-only delta SHA-256 `0831d697912609e8c8873a0fd5bb3bd31064cabbcdd4b2f07bfb9ca811ab8be1`, on top of the separately reviewed one-shot inventory change. Combined delta SHA-256 `217cd6362961de3024ee55313d731970aaa67c4868274406dac7695bf57001c4`.

The server samples the shared stream/relay semaphore and includes an optional count in the authenticated capability response. Existing old-peer decoding tolerates the additional field and current decoding accepts its absence. The serializer can drop telemetry to preserve the previous inventory size limit. The caller retains the peer-ID check, report validation and measured RTT. Production discovery stores the same snapshot in the worker pool and preserves its existing newer-query ordering.

Only stream placement prefers a qualified worker whose authenticated report has not recently advertised zero permits. The preference expires at the shorter of the worker TTL and the 15-second capability poll interval. Trust, resource and plugin eligibility are checked first. A sole or all-full eligible worker can still be tried; the receiver's semaphore continues to provide the hard admission decision. A snapshot can become stale between polling and use and simultaneous clients can still collide. It does not reserve a remote permit or retry a request.

The frozen four-node test repeatedly opted into a busy worker despite a proven idle alternate. Its green counterpart exercised the genuine legacy/current wire response, observed slot counts, directed work to the alternate and confirmed operation after capacity was released. The scheduler library tests (53) and daemon capability tests (7) passed. The separately reviewed one-shot unload change remains scoped to authenticated plugin inventory. No new execution or trust privilege follows from the advertised count.

Approved for the bounded source change at the exact hashes above. The proof concerns an authenticated local QUIC fixture and does not establish a production multi-host reliability score.
