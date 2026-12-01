# Ed25519 upgrade and production qualification

The candidate is `3a2a1cbff77ef81be0c55533b10e33deae0da6af`, source `sha256:9e704446d6f00db52111aca851cf86ffe71d1082f42cf4f7c7427fb150020b05`. It addresses RUSTSEC-2026-0620, which caused the previous candidate to fail release policy. The original rubric requires all six scores to exceed 95% and every mandatory release gate to pass. Unverified conditions receive zero credit. [Rubric](../../rubric-v1.json) · [Upgrade qualification plan](qualification-plan.md) · [Full assessment plan](full-review-plan.md) · [Independent adjudication](qa-rubric-adjudication.md)

| Metric | Literal | Conservative |
|---|---:|---:|
| Correctness | 9/10 · 90.00% | 9/10 · 90.00% |
| Authorization and isolation | 14/19 · 73.68% | 14/19 · 73.68% |
| Reliability | 4/6 · 66.67% | 4/6 · 66.67% |
| Interoperability | 0/5 · 0.00% | 0/5 · 0.00% |
| Performance | 1/4 · 25.00% | 0/4 · 0.00% |
| Release and operations | 4/13 · 30.77% | 4/13 · 30.77% |

The literal assessment records 32 passes, 3 failures and 22 unverified gates. The conservative assessment records 31 passes, 3 failures and 23 unverified gates. Both assessments hold the production release. [Literal ledger](../../runs/candidate-3a2a1cbf-final.json) · [Conservative ledger](../../runs/candidate-3a2a1cbf-conservative.json)

## Signing compatibility and the dependency audit

The root dependency graph now has a single Ed25519 implementation, ed25519-dalek 3.0.0, and a single Curve25519 implementation, curve25519-dalek 5.1.0. All 16 tracked lockfile graphs passed the existing dependency policy at official RustSec snapshot `8e1df30a77f2365512ddd787b0398c536ee78c1b`. After the database changed during qualification, all 16 passed again at `8b46c1ad6c00f8bf237b4b12a64652364eb3b2e8`. The preceding candidate failed the workspace audit against the December 1 advisory. [Refreshed dependency audit](current-advisories/dependencies.json) · [Initial candidate audit](dependencies.json) · [Earlier audit](../candidate-4b04e367/current-advisories/dependencies.json) · [Independent source review](qa-source-review.md)

A persisted identity produced the same public and private key encodings and the same historical detached signature. Independent tests used the previous verifier and OpenSSL to verify fresh signatures from the upgraded library. The new project verifier accepted a previously signed plugin using the stored keyring. Tests used temporary or deliberately public fixture identities. [Current verifier](independent-transition/receipt.json) · [Legacy verifier and package check](independent-transition/legacy-check-receipt.json)

## Test coverage and operations

Three complete locked workspace runs each passed 806 tests with 29 ignored. The two agent-session cases also passed in a separate serial run. The 73 Python tooling tests, rustfmt, strict workspace Clippy, rustdoc and static workflow checks passed. The saved cloud setup script rebuilt the developer binaries and WASI example. Starting the local daemon as documented reused its existing identity. Its doctor reported 12 checks passing and one warning about the native runner. [Workspace suite](workspace-tests/index.json) · [Tooling suite](tooling-regressions.json) · [Clippy](clippy.json) · [Documentation](rustdoc.json) · [Setup replay](cloud-onboarding.json)

Signed workload checks ran through the local WASI catalog and the HTTPS OCI path. The tier-operator exercise used two signed tier-3 WASI guests. Cancelling restored the previous ceiling, forced unloading disabled both guests across restart, and concurrent stale approvals were rejected. [Catalog workload](native-linux-release.json) · [OCI registry](oci-distribution-https.json) · [Tier operation results](wasm-tier-operator.log)

The release Cargo subcommand rebuilt and verified the published signed hello-world package using the archive and publisher keyring fetched from the review branch. The local Sigstore conformance suite and the signed package operator's publication, verification and rejection checks passed. [Rebuilt public package](public-package-release-binary.json) · [Operator workflow](package-operator/package-operator.json) · [Sigstore checks](sigstore-conformance.json)

The host admission tests observed 24 authorization cases and exercised 32 concurrent signed streams. After a worker restart, verified work resumed in 0.394 seconds in the isolated Linux fixture. TinyLlama 1.1B served six requests through the local API compatibility layer and produced 139 independently verified signed chunks. [Authorization and restart observations](auth-live-linux.json) · [Inference record](real-inference/result.json) · [Independent stream verification](real-inference-independent.receipt.json)

Two authenticated workers matched native Cargo on all 224 named dispositions in the unchanged nine-member rust-random/rngs workspace. Of the 224, 198 ordinary cases and 24 doctests passed, and two doctests were ignored. A second unchanged upstream suite, jaq, produced 68 immediate passes, 58 failures on both attempts, and two failures followed by success on a different worker in its 128 predeclared trials. Its full workspace still failed. The two suites supply separate evidence for parity and natural retries. [Named parity](distributed-rust-workspace/rngs-native-parity.json) · [All jaq trials and full-suite results](jaq-natural/README.md) · [Signed WASI fixture](distributed-rust-release-genuine.json)

The optional Tailscale adapter linked an online tailnet device to an explicitly paired Entanglement identity and routed signed work over a private WireGuard network. In the cold-start exercise, the first verified job completed 17.163 seconds after service startup. Verified work resumed 1.482 seconds after the worker overlay recovered and 0.630 seconds after the coordinator overlay recovered. The topology exercised four jobs and rejected the revoked peer. A separate three-node Iroh-to-WireGuard bridge enforced its grant allowance. All these networks ran in isolated namespaces on the same physical Linux host. [Ordinary dispatch](private-tailnet-ordinary-result.json) · [Bridge](private-tailnet-bridge-result.json) · [Recovery and ACL results](private-tailnet-recovery-result.json)

Encrypted restore preserved the peer identity, workload and revocation policy. The publisher incident exercise demonstrated containment and recovery with a separate replacement publisher. Bash, Zsh and Fish passed the wrapper exercise. The first Fish run timed out at container startup under concurrent build load. Its original failure is retained alongside the unchanged harness's rerun. [Restore](recovery-linux.json) · [Publisher incident](qa-publisher-incident.json) · [Shell results](wrapper-live-linux.json) · [First shell attempt](operational-attempts/shell-1/)

### Worker inventory finding

After an operator unloaded a signed plugin from the preferred worker, a new request reached that worker and received a typed refusal. The coordinator selected the same worker again for a separate request while a second allowed worker still had the plugin. The reproduction used authenticated QUIC, two real workers in one test process, an unchanged production scheduler and a test-only addition. Independent QA found no mandatory rubric condition that directly measures this transition. It is an additional release concern. [Reproduction and raw log](scheduler-unload-review/README.md) · [Independent adjudication](qa-rubric-adjudication.md)

A four-peer stream test found a second placement issue. One coordinator held all 32 stream slots on worker B. A separate coordinator fetched both workers' inventories, confirmed that B refused a new task as busy, and independently completed the same signed workload on idle worker D. With both workers allowed, a new request selected B and failed. Four separate release daemons reproduced the same failure over their normal operator interfaces. The worker enforced its admission limit correctly. The inventory supplied no way to distinguish the full worker from the idle one. [Four-peer reproduction](stream-capacity-review/README.md) · [Four-daemon release run](stream-capacity-review/daemon-workload/result.json)

After other test profiles rebuilt the workspace executable, a process check found that the daemon and the binary then on disk had different digests. The operator rebuilt the default profile, restarted the task-owned daemon with its existing identity, and verified the serving executable through the local socket. Both digests matched. The restarted instance reported 12 checks OK, one warning for native plugin support and zero failures. [Initial mismatch](cloud-process-initial-check.json) · [Serving binary verification](cloud-process-identity.json) · [Post-restart health](cloud-health-post-restart.json)

## Linux release artifacts and rolling upgrade

| Unsigned archive | SHA-256 | ABI result |
|---|---|---|
| Ubuntu 22.04 x86-64 | `17f751b97b433f9e4831da58b8d22d42251974891f99aa0498cc7c49f2017304` | Both executables require at most glibc 2.34 |
| Ubuntu 22.04 ARM64 cross-build | `e879778175f813348093814a02b14c45a7eecedac702f892ecc8f4c889769040` | Both executables require at most glibc 2.34 |
| Debian 13 x86-64 development build | `7c2cccc018bc919fefe4406897356dd59a225fb90a67d7d7e6b9e7753a0d2844` | The official release verifier rejects glibc 2.39 |

The ELF ceiling is glibc 2.35. Both Ubuntu archives passed the official check. Repacking their existing binaries reproduced each tarball and both digest sidecars. Ubuntu 22.04, Ubuntu 24.04, Debian 12 and Debian 13 userspaces installed the x86-64 archive, repeated the same-version installation and ran signed work. They shared one native x86-64 kernel. [Artifact manifest](native-archives.json) · [Installer and userspace matrix](jammy-x86/matrix-qualification/receipt.json) · [Predecessor archive and format controls](release-policy/qualification.json)

In a real Ubuntu 22.04 ARM64 userspace under QEMU, the ARM worker refused the package before its publisher was trusted. Authorized JSON Pointer work then succeeded locally and in both directions across ARM and native x86. Each nonce and chosen worker matched, only the intended worker's invocation counter advanced, and OpenSSL independently verified both package signatures. This topology used one physical x86-64 host. [ARM archive](jammy-arm/arm-archive.json) · [Signed work](jammy-arm/signed-workload.json) · [Signature verification](jammy-arm/independent-signature-verification.json)

Two paired x86-64 Linux daemons started with the previous archive. One upgraded in place, then the other upgraded. Both kept their existing identities, trust stores, configurations and signed plugins through all three stages. Six remote greetings and six remote streams passed. Independent OpenSSL verification accepted all 18 worker signatures and rejected all 18 altered messages. After revocation, both directions refused work and the worker counters stayed fixed. [Rolling-upgrade record](rolling-upgrade/result.json) · [Independent verification](rolling-upgrade/independent-check-receipt.json)

A second clean x86-64 Ubuntu 22.04 compilation took 18 minutes 29 seconds. Both independently compiled executables, the compressed archive and both checksum sidecars were byte-identical. The builds shared a physical host, pinned dependencies, toolchain and absolute build paths. [Rebuild protocol and comparison](jammy-x86/independent-rebuild/result.json)

## Measured performance

The predeclared comparison used the previous and patched unsigned Ubuntu 22.04 x86-64 archives on one physical host. 5 of seven routes met both engineering limits. The p95 ceiling was 105% of the previous value and the throughput floor was 95%. Absolute figures below are medians across the three recorded trials for each archive. Rates are requests per second for greetings and images per second for image processing. [Method and workload sizes](performance/preregistration.json) · [Raw trials and environment](performance/results.json)

| Route | Previous p95 (ms) | Patched p95 (ms) | Previous rate | Patched rate | Both limits |
|---|---:|---:|---:|---:|---|
| Local greeting, concurrency 1 | 0.621 | 0.464 | 1,999.90 | 3,240.40 | Pass |
| Local greeting, concurrency 4 | 1.721 | 1.143 | 4,484.70 | 5,638.90 | Pass |
| Remote greeting, concurrency 1 | 2.861 | 3.476 | 436.00 | 385.50 | Miss |
| Remote greeting, concurrency 4 | 5.059 | 5.939 | 1,049.20 | 982.10 | Miss |
| Image, local worker | 162.188 | 145.308 | 31.97 | 39.63 | Pass |
| Image, one remote worker | 205.685 | 170.370 | 29.50 | 31.53 | Pass |
| Image, three remote workers | 158.807 | 156.988 | 32.46 | 30.97 | Pass |

The primary run missed both limits for the remote greeting at concurrency one and four. A separately registered, balanced four-pair comparison repeated those routes with independently launched clusters and same-archive controls. At concurrency one, all four p95 and throughput comparisons met the limits. At concurrency four, one of four p95 comparisons missed and all throughput comparisons passed. Median patched-to-previous p95 ratios were 0.982 and 1.018. The supplemental experiment did not reproduce either primary miss at the predeclared three-of-four threshold. The primary outcome remains 5/7. The measurements do not isolate a signing-library performance effect. [Supplemental method](same-jammy-remote-supplement/preregistration.json) · [Complete repeats and controls](same-jammy-remote-supplement/results.json)

An additional crossover revisited the earlier f499-to-4b04 build-environment comparison. Two of four remote single-greeting p95 pairs exceeded the 5% ceiling, the median ratio was 0.985, and one same-archive repeat differed by a factor of 1.795. The previous source's original 4/7 result is preserved. [Earlier-cohort follow-up](remote-single-supplement/results.json)

Two genuine camera originals exercised the packaged RAW path with independent expected pixel hashes. All eight single-worker and mesh arms produced the expected RGB16 output. Each Canon job completed 12 tiles, each Nikon job completed six, and every designated worker took part. Across the three measured pairs, the single-worker median was 11.9064 seconds and the mesh median was 10.9821 seconds, a 1.0842× speedup. The 8,000-photo production workload requires three physical desktops. [RAW preregistration](raw-batch/preregistration.json) · [CLI output](raw-batch/first-series/benchmark-report.json) · [Reviewed workload record](raw-batch/result.json)

## Remaining release conditions

The governance checker found one named holder for each of five required roles and no rotation record. The production publisher ceremony requires two of three real custodians, and the production release requires signed artifacts and verified public provenance. A read-only check of the release mirror received a proxy denial. The main-branch protection API also denied the read-only request. [Governance checker output](governance-real.log) · [Mirror probe](authority-mirror-recheck.json) · [Branch metadata request](authority-branch-recheck.json)

The full platform matrix calls for native Intel and Apple Silicon macOS, native ARM64 Linux, and independent physical LAN, WAN and tailnet hosts. The 70B inference workload requires a suitable GPU and a separate battery laptop. The full RAW workload requires 8,000 originals and three physical desktops. The performance gate also needs an approved production baseline. The three tier-lowering checks require a loaded tier-5 agent host. The native runner remains under development, and the daemon refuses native plugins. [Production contracts](../../rubric-v1.json) · [Platform health](cloud-health.json) · [Independent review](qa-supplement.md)

Run `python3 docs/testing/production-review/evidence/candidate-3a2a1cbf/verify-review.py` from the evidence commit to verify the two scorecards and their sources. For each available local archive add `--archive PATH` to check its hash, contents and expected Linux ABI result. [Verifier](verify-review.py)
