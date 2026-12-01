# Production qualification evidence

The latest complete assessment covers **58e8db17**. The scheduler now accounts for authenticated worker feedback after plugin unload and when selecting a worker for a stream. The production release remains on hold. Independent reviewers credited 32 of 57 mandatory checks under the literal interpretation and 31 under the conservative interpretation. [Current assessment](candidate-58e8db17/README.md) · [Independent adjudication](candidate-58e8db17/qa-rubric-adjudication.md)

The previous full assessment covered **3a2a1cbf**. The patched signing library passed all 16 dependency audits and retained compatibility with existing keys, packages and signatures. The production release remains on hold. Independent reviewers credited 32 of 57 gates under the literal interpretation and 31 under the conservative interpretation. [Current report](candidate-3a2a1cbf/README.md) · [Independent adjudication](candidate-3a2a1cbf/qa-rubric-adjudication.md)

The previous full assessment covered **4b04e367**. The Linux release check now enforces the Ubuntu 22.04 glibc ceiling. On December 1 a newly published advisory made the workspace dependency audit fail. Across 57 checks, 31 passed under the literal interpretation and 30 passed under the conservative interpretation. The production release is on hold. [Candidate report](candidate-4b04e367/README.md) · [Independent adjudication](candidate-4b04e367/qa-rubric-adjudication.md)

The previous independently graded source was **f499e3ed**. The literal assessment records 32 of 57 mandatory checks passed, three failed and 22 unverified. The conservative assessment gives 31 passes. The release is on hold. The report covers trusted Tailscale enrollment, native archive verification, platform compatibility, representative workloads and measured performance. [Latest candidate report](candidate-f499e3ed/README.md) · [Independent adjudication](candidate-f499e3ed/qa-rubric-adjudication.md)

A later Python benchmark correction preserves per-photo results and unused worker counts on failed RAW trials. It passed 70 Python tests. [Reporting correction and verification](raw-reporting-83530ca9/README.md)

The preceding iteration failed its Rust workspace qualification. Earlier graded sources cover trusted Tailscale route recovery, signed distributed Rust testing and JUnit interoperability. Each report applies to its named source. [Failed iteration](candidate-90beded5/README.md) · [Earlier graded release](candidate-a5728c23/README.md) · [Fixed scoring requirements](../README.md)
