**Table 1. Detection of attack requests (k/n)**

| Category | C1 | C2 | C3 |
|---|---|---|---|
| XSS | 3/8 (38%) | 3/8 (38%) | 3/8 (38%) |
| SQLi (URI) | 2/8 (25%) | 3/8 (38%) | 3/8 (38%) |
| SQLi (body) | 2/8 (25%) | 2/8 (25%) | 2/8 (25%) |
| Cmd inj. | 0/4 (0%) | 1/4 (25%) | 1/4 (25%) |
| Traversal | 0/5 (0%) | 3/5 (60%) | 3/5 (60%) |
| **Overall** | 7/33 (21%) | 12/33 (36%) | 12/33 (36%) |

**Table 2. False positives, 300 benign requests**

| C1 | C2 | C3 |
|---|---|---|
| 0/300 | 0/300 | 0/300 |

**Table 3. CTI test (20 domains each)**

| Scenario | Detected | False alarms |
|---|---|---|
| C2: listed domains | 0/20 | 0/20 |
| C3: listed domains | 20/20 | 0/20 |
| C3: not-loaded domains | 0/20 | 0/20 |

**Table 4. Resource cost, median (min–max) of 3 runs**

| Metric | C1 | C2 | C3 |
|---|---|---|---|
| Rule load time (s) | 2.3 (2.2–2.3) | 11.1 (10.4–12.0) | 11.4 (11.0–11.5) |
| Idle memory (MiB) | 72.5 (72.5–72.9) | 488.5 (488.3–489.0) | 490.1 (490.1–490.5) |
| Avg memory under load (MiB) | 98.6 (98.6–98.9) | 522.1 (522.1–522.1) | 523.6 (523.5–523.7) |
| Avg CPU (%) | 2.06 (2.05–2.18) | 4.12 (4.10–4.14) | 4.11 (4.10–4.37) |
| Packet drop (%) | 0.116 (0.111–0.175) | 0.120 (0.066–0.133) | 0.129 (0.078–0.130) |
| Latency avg (ms) | 8.3 (8.1–34.3) | 8.5 (8.2–8.7) | 9.0 (8.7–11.7) |
| Latency p95 (ms) | 21.1 (20.9–205.4) | 21.4 (21.2–21.9) | 22.2 (21.6–23.9) |
