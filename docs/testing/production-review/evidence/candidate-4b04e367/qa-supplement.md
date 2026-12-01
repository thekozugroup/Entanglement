# Independent verification of candidate measurements

Independent QA reviewed commit `4b04e367f25f8233f064cb2d0fdd39f604756c1e`, source `sha256:4cf96396280ef115c03ca09ad438ee0987a9182d222ba0a8e51edec35fd20648`. The accompanying declaration records the SHA-256 of each reviewed evidence file.

## Native x86-64 release

The first Jammy build stopped at its resource guard. The continuation used the same target and frozen source, completed the locked release build, and produced a 28,969,311-byte unsigned archive. QA recomputed SHA-256 `fc85a9f15439bccb6acf36a848c7ecf458b98c88852d21bce67ee653107857b2` and BLAKE3 `193d1596fd318e7970981957f7c8e08e9ee429e1ea584c17c1cb51c1a821eb64`, matched both checksum sidecars, and verified all six archive members. Both ELFs require at most glibc 2.34. The exact-source developer-host archive failed the official 2.35 ceiling on a requirement for 2.39. The older archives named in the release-policy controls serve solely as test inputs to this candidate's checker.

The native installer fixture installed the expected CLI and daemon with two requests. A same-version repeat made zero additional requests. The fixture substituted local archive and checksum bytes for HTTPS. Ubuntu 22.04, Ubuntu 24.04, Debian 12 and Debian 13 each ran the signed guest using the Jammy archive. The paired case recorded refusal before publisher trust, exact output afterward and a single invocation on the chosen worker, with zero coordinator invocations. These four userspaces share one x86-64 host.

The local release-policy check passed all 73 Python tests, formatting, Clippy, rustdoc, workflow syntax checks and the archive acceptance and refusal controls. QA rehashed their logs. Each of three separate full workspace logs reports 805 passed, zero failed and 29 ignored. The two selected serial agent-session tests passed. The Darwin static controls inspect Mach-O fixtures from Linux. Hosted macOS execution, independent physical hosts, production signing and a production release ceremony remain unevidenced.

## Supply chain and inference

On December 1, cargo-deny checked all 16 lockfile graphs against official RustSec database `de4a3c7e9234de943aab02d2def9a317873c6dc4`. The root graph failed for RUSTSEC-2026-0620 on curve25519-dalek 4.1.3 and 5.0.0. Fifteen graphs passed. The November 27 scan used an earlier database. The advisory applies to specific x86-64 AVX-512 build and runtime conditions. No runtime exploit or binary exposure is established by the lockfile scan. The mandatory clean dependency policy gate fails.

The TinyLlama 1.1B trial used separate Entanglement processes on one x86-64 host. QA rehashed its result, server log, independent verifier and peer fingerprint source. The verifier recorded 140 direct completion tokens and 139 authenticated output chunks over six requests. The production 70B distributed inference target remains unevidenced.

## Cross-compiled AArch64 release and signed interoperability

The first detached launcher returned success before compilation completed. The retained diagnosis and the actual foreground build receipt distinguish that launcher from the completed build. QA rehashed all three local archives, both sidecars of each archive, and the two executables in each archive. The unsigned Jammy AArch64 archive has SHA-256 `2084ca05c298cde809ea6a7540407702d66156b39390afad4a2d3caf94773911` and BLAKE3 `117de9f6040f855fe9222c221267df98e9a4c182fe29a1ad6e2dd68616a4c0df`. Both AArch64 executables require at most glibc 2.34. Both Jammy repacks reproduced archive and sidecars byte-for-byte from the existing executable bytes. Independent recompilation remains unverified.

A signed json-pointer guest ran in the AArch64 Ubuntu 22.04 userspace under QEMU. The fixture refused the publisher before trust. Across loopback QUIC, the requested and chosen worker matched in each direction, exact results matched and only the selected worker advanced its invocation count. Both publishers' signature checks succeeded independently. These are two userspaces on one x86-64 machine. Native AArch64 hardware and the full production platform matrix remain outstanding.

## Engineering performance comparison

QA verified all ten raw files by digest and recomputed both median ratios for each of the seven predeclared routes. Four met both limits. In the single remote greeting, candidate p95 was 1.534 times reference p95 and throughput was 0.941 times reference throughput. For local image processing, the ratios were 1.094 and 0.964. For the three-worker remote image route, they were 1.103 and 0.853. The other four routes met both limits. The reference is an older developer-host build, and the measurements use one host. PERF-BASELINE still lacks a production-approved reference.

## RAW batch

All eight route arms completed in the single preregistered run, including both warmups. QA checked all eight trial records, including 12 Canon and 6 Nikon tiles per arm, worker participation and the two fixed PNG digests. The three measured single-worker arms had median wall time 10.414182 seconds. The three measured mesh arms had median 9.753900 seconds, giving 1.067694× speedup. All three remote workers ran on the same Linux host. PERF-IMAGE requires 8,000 photos, three physical desktops and at least 10× speedup.
