# Independent verification of the cryptographic migration

Independent QA reviewed commit `3a2a1cbff77ef81be0c55533b10e33deae0da6af`, source `sha256:9e704446d6f00db52111aca851cf86ffe71d1082f42cf4f7c7427fb150020b05`. The accompanying declaration binds the examined evidence by SHA-256.

## Stored identities and compatibility

All twelve signing integration tests passed, including the stored-identity regression. Using a freshly linked project signing library, QA independently decoded the 2.2.0 test identity, obtained the same public-key fingerprint, reproduced both PEMs exactly and reproduced its historical detached signature. The candidate then signed a fresh random 64-byte challenge with the stored identity and with a newly OS-generated identity. OpenSSL verified both signatures. A separate verifier linked to the old 2.2.0 library accepted both and rejected the altered-message controls. The candidate source, tool and library hashes, public verification material and complete checks are recorded in the two transition receipts. The fresh signing key was held in the process and was never serialized.

The candidate's independently linked OCI and signing libraries accepted the archived platform fixture using its existing publisher keyring and detached signature and returned `b7f8ba591af7a3edef4f428b7dd0a75c/hello-world@0.1.0`. The historical archive is a test input to the new verifier. All execution and result receipts in this qualification belong to the current source.

## Dependency policy

The root lockfile contains curve25519-dalek 5.1.0 and ed25519-dalek 3.0.0. On December 1 the official RustSec database snapshot `8e1df30a77f2365512ddd787b0398c536ee78c1b` was fetched and recorded. QA independently checked manifest and lockfile hashes for all sixteen graphs, their policy outcomes, and the compressed execution-log digests. All sixteen passed advisories, bans, licenses and source checks. A later official fetch advanced the database to `8b46c1ad6c00f8bf237b4b12a64652364eb3b2e8`. QA independently checked the refreshed manifest, lockfile and compressed execution-log hashes. All sixteen graphs passed again. The recorded December 1 root failure for the earlier 4b04e367 source stays with that revision.

## Automated tests, distributed Rust and inference

QA independently recomputed the totals and verified the hashes of all three full workspace logs. Each run reported 806 passed, zero failed and 29 ignored. Both selected serial agent-session cases passed.

All 224 named outcomes matched across the nine upstream rngs workspace members. Native and distributed runs each passed 198 ordinary tests and 24 documentation tests and ignored the same two documentation tests. A separate prospectively fixed 128-block jaq campaign recorded two natural cross-peer fail-then-pass recoveries. The complete verification classified 68 remote blocks as passing immediately, 58 as failing both attempts and two as recovering. The complete outer orchestrator output was unavailable. Its separate transcript is explicitly labeled reconstructed, and the substantive measurements use the original inner receipts and logs. The stricter PERF-TEST lane still needs the natural retry and parity in the same workspace.

Six TinyLlama 1.1B CPU requests completed on a single x86-64 Linux host. The verifier checked 139 signed stream chunks and 140 direct completion tokens. QA matched the result, server log, verifier and fingerprint source hashes. Production-scale 70B distributed inference remains unverified.

## Reproduced scheduler defect after an ordinary plugin unload

A separate local QUIC regression exercise added one test to the frozen candidate. QA verified the hashes of the six frozen inputs, test-only patch and failing log. Two authenticated, allowed workers had previously loaded the same signed plugin. After the preferred worker unloaded it, the first request returned PluginNotLoaded. The next independent request selected that same stale worker and failed again while the alternate still held the plugin. The fixture exited 101. The signed-workload trust checks did not identify unauthorized execution.

This is a release-relevant availability defect. It lies outside the cited rubric cases for nominal catalog routing, overloaded workers, daemon restart and physical partition recovery. Its failure is reported alongside the 57 fixed dispositions. A proposed scheduler fix and its separate test runs concern a later source.

## GNU release checks and rolling upgrade

The Jammy x86-64 archive measured 28,824,003 bytes. QA recomputed its SHA-256 `17f751b97b433f9e4831da58b8d22d42251974891f99aa0498cc7c49f2017304`, BLAKE3 `4b27fa4649a63366c4908abd4b5958780dd6f5e2f7a63950af21b50ffbdac294` and all six member hashes. The developer-host archive from the same source failed the official glibc 2.35 ceiling because it requires 2.39. The native Linux installer fixture made two requests for installation and zero additional requests on repeat. Ubuntu 22.04, Ubuntu 24.04, Debian 12 and Debian 13 each installed the archive locally, repeated installation, and executed the signed guest. The paired test refused the publisher before trust and then recorded the expected output and exactly one invocation on the chosen worker. The release checker exercised four historical tarballs as controlled inputs and twelve static format controls on this source, including LLVM-linked Mach-O fixtures. Darwin execution remains unverified.

The rolling test began with two existing 4b04 Jammy daemons, replaced the eastern daemon only, then replaced the western daemon. Persisted identity, trust and signed workload data survived throughout. QA checked both live executable hashes at each stage, six selected remote workers and six counter increments. Using OpenSSL and independent worker fingerprint derivation, QA verified all 18 signatures on six unique stream task IDs and rejected all 18 altered transcripts. After revocation, both directions refused work without increasing worker invocations. This migration exercised two daemons on one Linux host.

The unsigned Jammy AArch64 archive had SHA-256 `e879778175f813348093814a02b14c45a7eecedac702f892ecc8f4c889769040`. QA verified all three archives against their SHA-256 and BLAKE3 digests, per-sidecar hashes and executable hashes. Both Jammy archives require at most glibc 2.34. Repacking from the existing binaries reproduced both archive and sidecars for both targets. A signed guest passed in the QEMU AArch64 userspace, then dispatched across private loopback QUIC from native x86 to emulated ARM and in reverse. Each request selected its intended worker, returned the expected bytes and invoked the guest remotely. Neither peer demonstrated native AArch64 hardware.

A separately preregistered x86-64 rebuild began with an absent source and target work path and a clean PID marker. On the same physical host, the same pinned image and toolchain independently compiled both binaries from frozen source. The run completed in approximately 18 minutes and 28 seconds. Both executables, the complete tarball, the SHA-256 sidecar and the BLAKE3 sidecar matched the original bytes. QA verified the plan and compiler log hashes and compared the original and independently built files. This is an independent compilation on one host. Independent builders on separate hardware and equivalent rebuilds of the other release targets remain unverified.

## Preregistered engineering and RAW workloads

Five of seven engineering routes met both comparison limits using the unsigned 4b04 Jammy archive as reference. QA independently checked the raw input hashes and recomputed medians and ratios. For remote greeting at concurrency one, the patched candidate's p95 latency was 1.2150 times the reference and throughput was 0.8842 times the reference. At concurrency four the corresponding ratios were 1.1739 and 0.9360. Both local greeting routes and all three image routes met the limits. This comparison lacks a production-approved baseline.

All eight RAW arms completed. QA checked exact fixed PNG digests, positive participation from every intended worker, 12 Canon and 6 Nikon tile records per arm, and the independently recomputed medians. Three measured single-worker arms had a median of 11.906417 seconds. Three measured mesh arms had a median of 10.982081 seconds, or 1.084168× speedup. This two-photo run used one physical Linux host.

Two separate diagnostic series examined repeatability. The first used historical f499 and 4b04 binaries. Just two of its four cross-archive p95 ratios exceeded the threshold, and the largest same-archive p95 spread was 1.7954. It provides no performance measurement of the 3a2a binary.

The second diagnostic directly compared 4b04 and 3a2a Jammy archives. QA rehashed all twelve arm logs and recomputed the four cross-archive p95 and throughput ratios for each remote route. At concurrency one, zero of four pairs missed either limit. At concurrency four, one pair missed the p95 limit and none missed the throughput limit. Neither primary slowdown recurred in three of four pairs. The original five-of-seven engineering result remains the preregistered primary finding.

## Reproduced stream placement defect during overload

A separate four-node QUIC regression added only a test overlay to the frozen product source. QA verified the original source, fixture, log and overlay patch digests. After 32 accepted and verified streams filled B, an independent coordinator C received a busy refusal when it selected B explicitly. Selecting only D succeeded with signed output. Giving C permission to select either B or D still returned B's busy refusal. The frozen regression exited 101 before reaching its post-release assertion. This is avoidable loss of cluster availability while B is full, independently of the plugin unload finding.

REL-LIMITS measures bounded admission, backpressure and eventual service after resources recover. Its separate measured fixture admitted at most 32 and completed a 12-chunk healthy stream approximately 144 ms after capacity was freed. The new four-node finding concerns work refused during saturation despite an available alternate. Retaining the REL-LIMITS disposition carries no claim that the scheduler distributes streams correctly across available capacity.

Four real daemons independently reproduced the same stream defect at their public RPC interfaces. The second coordinator restarted after saturation. Its idle-only request returned four verified signed chunks and raised only the idle worker's count, from 1 to 2. Permitting both workers returned a busy refusal in 4.54 ms with counts unchanged at 34 and 2. QA verified the result, protocol and failure-transcript digests. Evidence is in [the four-daemon result](stream-capacity-review/daemon-workload/result.json).
