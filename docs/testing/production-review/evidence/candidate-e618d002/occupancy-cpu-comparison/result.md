# Cross-coordinator CPU workload

Both versions placed all 24 foreground resize calls on the alternate worker in every loaded arm. The workload therefore did not demonstrate an incremental placement benefit from the new occupancy hint. In the idle phases all 24 calls in each arm went to the subsequently occupied worker. Every foreground output matched the pinned reference, and all 96 loaded calls plus the directed reachability controls fell completely inside the background guest's reported execution window. The background workers used between 0.963 and 0.974 CPU seconds per wall second across the load span. One machine hosted two workers on distinct cores and two remote coordinators.

| Arm | Idle p95 ms | Idle images/s | Loaded p95 ms | Loaded images/s | Loaded calls at alternate |
| --- | ---: | ---: | ---: | ---: | ---: |
| 58e8 A1 | 100.942 | 10.6767 | 166.346 | 6.9205 | 24/24 |
| e618 B1 | 131.665 | 11.1091 | 166.287 | 6.9388 | 24/24 |
| e618 B2 | 98.446 | 11.6194 | 220.079 | 6.7040 | 24/24 |
| 58e8 A2 | 112.550 | 10.2771 | 247.141 | 5.7506 | 24/24 |

Matched B/A loaded p95 ratios were 0.99965 and 0.89050. Matched throughput ratios were 1.00264 and 1.16581. Same-version repeats varied substantially: A2/A1 loaded p95 was 1.48570 and throughput 0.83094; B2/B1 p95 was 1.32349 and throughput 0.96616. These four arms provide no clear attribution of performance differences to the change.
