# hemux, dnsproxy and numa

Median of 3 rounds (min–max), order rotated each round. hemux sha256 acb5fa9cbb95, dnsproxy v0.87.2, numa 0.26.0, dnsperf 2.14.0-5.
Server CPUs 0-7, generator and upstreams on 8-13, kernel 7.0.14-linuxkit, aarch64.
List: HaGeZi Pro (filter_48.txt), 242,394 rules. Upstreams: 4 local DoH servers (dnsproxy), origin delay 10 ms.

| | hemux | dnsproxy | numa |
|---|---:|---:|---:|
| binary size, bytes | 4,705,648 | 11,534,496 | 11,210,344 |
| start until the list blocks, s | 0.24 (0.24–0.24) | 0.46 (0.46–0.47) | 0.24 (0.23–0.24) |
| RSS, list loaded, KB | 5,456 (5,456–5,460) | 217,812 (213,544–219,672) | 20,572 (18,688–26,536) |
| anonymous, list loaded, KB | 1,784 (1,784–1,788) | 208,640 (204,500–210,564) | 13,112 (11,228–19,076) |
| peak RSS, list loaded, KB | 5,456 (5,456–5,460) | 217,812 (213,544–219,672) | 25,676 (25,568–26,536) |
| RSS, after load, KB | 6,532 (6,524–6,532) | 412,100 (411,168–416,112) | 37,608 (35,920–45,984) |
| anonymous, after load, KB | 2,860 (2,852–2,860) | 401,908 (400,976–405,920) | 30,148 (28,460–38,524) |
| peak RSS, after load, KB | 6,532 (6,524–6,532) | 443,980 (435,260–446,000) | 39,896 (37,792–48,252) |
| cached p50 at 1,000 q/s, µs | 189 (171–191) | 284 (270–297) | 196 (195–197) |
| cached p95 at 1,000 q/s, µs | 254 (242–262) | 414 (365–447) | 251 (249–318) |
| cached p99 at 1,000 q/s, µs | 359 (281–425) | 651 (515–732) | 303 (299–598) |
| cached CPU per query at 1,000 q/s, µs | 60.0 (58.3–66.7) | 251.7 (230.0–260.0) | 80.0 (78.3–86.7) |
| cached RAM during the run, MB | 5.7 (5.7–5.7) | 273.5 (263.6–276.2) | 26.1 (25.7–31.2) |
| cached q/s reached | 1,000 (1,000–1,000) | 1,000 (1,000–1,000) | 1,000 (1,000–1,000) |
| cached lost | 0 (0–0) | 0 (0–0) | 0 (0–0) |
| blocked p50 at 1,000 q/s, µs | 174 (153–185) | 254 (247–257) | 204 (194–205) |
| blocked p95 at 1,000 q/s, µs | 232 (223–236) | 402 (341–408) | 265 (244–289) |
| blocked p99 at 1,000 q/s, µs | 269 (257–451) | 610 (487–740) | 311 (288–430) |
| blocked CPU per query at 1,000 q/s, µs | 58.4 (56.7–61.7) | 215.0 (201.7–218.3) | 78.3 (78.3–85.0) |
| blocked RAM during the run, MB | 5.7 (5.7–5.7) | 276.3 (263.9–294.9) | 25.9 (25.7–32.6) |
| blocked q/s reached | 1,000 (999–1,000) | 1,000 (1,000–1,000) | 1,000 (1,000–1,000) |
| blocked lost | 0 (0–0) | 0 (0–0) | 0 (0–0) |
| uncached p50 at 200 q/s, µs | 11,801 (11,763–12,089) | 12,295 (12,084–12,299) | 11,967 (11,785–12,324) |
| uncached p95 at 200 q/s, µs | 12,733 (12,730–13,327) | 13,424 (13,024–13,492) | 12,815 (12,797–13,410) |
| uncached p99 at 200 q/s, µs | 13,393 (13,349–14,465) | 14,206 (13,445–14,373) | 13,570 (13,409–14,213) |
| uncached CPU per query at 200 q/s, µs | 208.3 (200.0–250.0) | 658.3 (575.0–691.7) | 450.0 (366.7–591.7) |
| uncached RAM during the run, MB | 6.1 (6.1–6.1) | 276.4 (270.4–295.0) | 28.2 (26.2–32.7) |
| uncached q/s reached | 200 (200–200) | 200 (200–200) | 200 (200–200) |
| uncached lost | 0 (0–0) | 0 (0–0) | 0 (0–0) |
| max cached q/s, 1 server CPU | 432,681 (428,298–436,291) | 59,489 (57,531–61,997) | 135,741 (135,441–136,557) |
| – RAM during the run, MB | 5.7 (5.7–5.7) | 486.0 (484.1–486.1) | 27.1 (25.3–29.1) |
| – server CPUs used | 1.00 (1.00–1.00) | 1.00 (1.00–1.00) | 1.00 (1.00–1.00) |
| – generator CPUs used | 2.16 (2.15–2.17) | 1.04 (1.04–1.06) | 2.15 (2.15–2.18) |
| – CPU per query, µs | 2.31 (2.29–2.34) | 16.80 (16.25–17.37) | 7.36 (7.31–7.38) |
| – lost | 439 (438–440) | 326 (326–326) | 0 (0–27) |
| max blocked q/s, 1 server CPU | 471,494 (455,190–476,492) | 69,122 (66,401–69,534) | 151,033 (149,997–156,225) |
| – RAM during the run, MB | 5.7 (5.7–5.7) | 486.1 (484.3–486.2) | 27.5 (25.3–29.1) |
| – server CPUs used | 1.00 (1.00–1.00) | 1.00 (1.00–1.00) | 1.00 (1.00–1.00) |
| – generator CPUs used | 2.23 (2.22–2.25) | 1.12 (1.10–1.14) | 2.21 (2.20–2.23) |
| – CPU per query, µs | 2.12 (2.10–2.20) | 14.53 (14.53–15.05) | 6.61 (6.40–6.66) |
| – lost | 438 (437–439) | 327 (326–327) | 0 (0–14) |
| max cached q/s, 4 server CPU | 1,100,503 (1,096,462–1,146,303) † | 179,942 (179,244–181,536) | 475,744 (475,545–476,394) |
| – RAM during the run, MB | 5.9 (5.9–5.9) | 490.2 (479.6–492.1) | 34.9 (32.7–39.6) |
| – server CPUs used | 3.41 (3.39–3.48) | 3.72 (3.67–3.73) | 3.99 (3.99–3.99) |
| – generator CPUs used | 5.78 (5.78–5.80) | 3.31 (3.30–3.31) | 4.54 (4.50–4.59) |
| – CPU per query, µs | 2.95 (2.90–2.97) | 20.59 (20.13–20.71) | 8.37 (8.37–8.38) |
| – lost | 218 (215–218) | 371 (363–406) | 380 (380–396) |
| max blocked q/s, 4 server CPU | 1,134,508 (1,111,274–1,142,975) † | 188,022 (187,011–188,360) † | 511,326 (511,007–512,342) |
| – RAM during the run, MB | 5.9 (5.9–5.9) | 483.0 (479.8–486.9) | 35.7 (33.2–39.1) |
| – server CPUs used | 3.19 (3.16–3.21) | 3.42 (3.39–3.46) | 3.99 (3.99–3.99) |
| – generator CPUs used | 5.75 (5.75–5.77) | 3.32 (3.32–3.34) | 4.62 (4.55–4.63) |
| – CPU per query, µs | 2.81 (2.81–2.85) | 18.34 (18.13–18.35) | 7.79 (7.78–7.80) |
| – lost | 0 (0–0) | 409 (379–413) | 409 (401–417) |
| max cached q/s, 8 server CPU | 936,270 (931,867–949,719) † | 170,701 (163,389–182,537) † | 600,783 (600,488–603,255) † |
| – RAM during the run, MB | 6.4 (6.4–6.4) | 434.1 (425.8–436.2) | 37.9 (37.6–45.9) |
| – server CPUs used | 3.73 (3.72–3.75) | 4.60 (4.43–4.74) | 6.95 (6.93–6.97) |
| – generator CPUs used | 5.56 (5.55–5.58) | 3.40 (3.36–3.45) | 4.58 (4.53–4.59) |
| – CPU per query, µs | 3.81 (3.78–3.82) | 26.87 (25.93–27.18) | 11.56 (11.49–11.57) |
| – lost | 218 (218–218) | 331 (328–332) | 424 (408–427) |
| max blocked q/s, 8 server CPU | 911,302 (887,885–928,265) † | 165,487 (157,057–166,962) † | 601,991 (601,106–603,612) † |
| – RAM during the run, MB | 6.4 (6.4–6.4) | 425.3 (416.4–427.7) | 39.6 (37.8–47.8) |
| – server CPUs used | 3.61 (3.56–3.66) | 4.14 (4.02–4.16) | 6.64 (6.56–6.66) |
| – generator CPUs used | 5.60 (5.60–5.61) | 3.38 (3.31–3.39) | 4.44 (4.31–4.45) |
| – CPU per query, µs | 3.95 (3.93–4.00) | 25.22 (24.83–25.55) | 10.98 (10.94–11.05) |
| – lost | 0 (0–83) | 326 (306–350) | 411 (405–417) |

† lower bound: the server used under 90% of its CPUs or the generator over 85% of its 6: the load generator or socket spread was the limit, not only the server.

## Correctness

460 questions (allowed A/AAAA/TXT, listed A/AAAA) asked of all three; no answer lost; every listed name blocked by all three.

- Same rcode and record types everywhere.
- Unlisted subdomains of a listed name blocked: hemux 20/20, dnsproxy 0/20, numa 20/20.
- HTTP/2 requests seen by each of the 4 upstreams in the check (Go's http2debug): hemux [160, 0, 0, 0]; dnsproxy [41, 52, 41, 46]; numa [161, 2, 1, 1]. All three have the same 4 upstreams configured.

## What each was given

- hemux: the list file as is; cache 10,000 entries; `rate_limit = 0`; dashboard off (no statistics, no log); hedge 200 ms.
- numa: the list file as is; cache 10,000 entries, min_ttl 0; proxy, DoT, mobile API, LAN off; `RUST_LOG=warn`; hedge 200 ms. Its HTTP API and in-memory 1,000-entry query log and statistics cannot be turned off.
- dnsproxy: no adblock syntax, so the 242,394 `||domain^` rules as a hosts file (`0.0.0.0 domain` and `:: domain`; with the first alone AAAA goes upstream), which matches exact names only, not subdomains; cache 4 MiB (sized in bytes); `--ratelimit=0`; no query log; default load_balance.
- TLS: hemux and dnsproxy read the system CA bundle plus the local CA (`SSL_CERT_FILE`). numa trusts only roots built into it: the copy run here has ISRG Root X1 overwritten by the local CA of the same length (no other change).
- The upstreams are local, so uncached latency is forwarding cost plus the fixed delay, not internet latency.
