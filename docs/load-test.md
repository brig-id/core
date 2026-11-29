# Load test

What `editions.md` §2 ("Sizes") of the specification asks: each edition filled to ten times
the top of its intended range, then its peak held for an hour, with a sign-in under 300 ms
at the 95th percentile, on a stated machine. The tool is
[`crates/brigid-bench`](../crates/brigid-bench); the full reports are the JSON files next to
this page.

## The machine

One laptop for every run, the server and the bench on it together:

| | |
| --- | --- |
| Processor | AMD Ryzen 5 6600H, 6 cores, 12 threads |
| Memory | 14 GiB (not limited for the server) |
| Disk | an NVMe SSD, through a Docker volume (a development container) |
| System | Linux 7.0 |

To stand for smaller machines, the server is held to **one processor** for seedling and **two**
for grove (`taskset`); the bench runs on the others. The figures are therefore a single core
of a recent laptop processor, not a Raspberry Pi: a board of that class has cores several
times slower, and its own figures are still to measure.

## What the bench does

1. **Fill**: sign-ups, each with its recovery code and ten identities, eight at once.
2. **Limits**: one account taken to 200 identities and 50 passkeys (the maxima in the code),
   then signed in 100 times; then 20 sign-ups from one address.
3. **Peak**, for an hour: a person signing in to a site, started at the edition's peak rate:
   `/authorize`, the passkey sign-in, the linking page, the approval, `/token`.

A latency is the time of the server's answers, measured from the bench; the software
passkey's own signing is not counted. *Sign-in* is the two requests of the passkey
ceremony, the figure the rule is about.

## Results, 2026-11-29

### seedling — 100 accounts, 1,000 identities, 0.3 per second, one processor

Report: [`seedling-2026-11-29.json`](load-test/seedling-2026-11-29.json). Server: seedling at
`main` of 2026-11-29, with this pull request's first fix (WAL, `BEGIN IMMEDIATE`; not yet
the session fix).

| | Count | p50 | p95 | p99 | max |
| --- | --- | --- | --- | --- | --- |
| **Sign-in** (peak) | 1,081 | 15.6 ms | **20.1 ms** | 25.8 ms | 999 ms |
| Sign-in to a site, whole (peak) | 1,081 | 27.2 ms | 32.5 ms | 37.5 ms | 1,007 ms |
| Sign-up (fill, eight at once) | 100 | 16.7 ms | 192 ms | 769 ms | 1,943 ms |
| Sign-in, account at 200 identities and 50 passkeys | 100 | 8.8 ms | 10.5 ms | 11.8 ms | 12.2 ms |
| Its identities listed | 100 | 3.0 ms | 3.6 ms | 3.9 ms | 4.0 ms |

- **Held:** 1,081 sign-ins to a site in the hour, none failed; the sign-in at the 95th
  percentile is fifteen times under the 300 ms.
- The fill made 100 accounts in 7 s (14 per second).
- The 201st identity and the 51st passkey were refused, as the limits say.
- Of 20 sign-ups from one address, 2 went through: the rate limit of the ceremonies (5 in a
  burst) stops them long before `sign_ups_per_ip_per_day`. A refusal takes 0.1 ms.

### grove — 10,000 accounts, 100,000 identities, 30 per second, two processors

**Not held as the store is now (`synchronous = FULL`); held with `synchronous = NORMAL`.**

| Run | Fill | Peak | Sign-in p95 | Failed |
| --- | --- | --- | --- | --- |
| WAL, `BEGIN IMMEDIATE`, `FULL`, before the session fix ([report](load-test/grove-2026-11-29-before.json)) | 10,000 in 12 min | one hour | **29.9 s** | 16,297 of 108,001 (timeouts, 55 "locked") |
| the same with the session fix (one commit, the index) | stopped at 1,900: "locked" | — | — | — |
| the session fix not built yet, `NORMAL` ([report](load-test/grove-2026-11-29-synchronous-normal.json)) | 10,000 in 83 s | 10 minutes | **7.5 ms** | 0 of 18,001 |

What it shows:

- **The disk sets the ceiling.** This one takes 3 ms per `fsync`. With `FULL` every commit
  waits for it, and a sign-in to a site commits five to seven times (the session, the
  passkey's counter, the last sign-in, the session pushed back on each page, the identity
  chosen for the site). At 30 per second that is 150 to 210 waits a second, one at a time:
  the queue grows until requests wait out the five-second busy timeout. With `NORMAL` a
  commit in WAL mode does not wait for the disk, and the same grove answered in 7.5 ms.
- **Sessions piled up**: the delete of expired sessions at each sign-in read the whole
  table, without an index on the idle deadline, under the write lock. Fixed (schema step
  6), and the three writes of a sign-in are now one commit.
- seedling's peak (0.3 per second) is far from this ceiling, and holds with `FULL`.

**For the owner:** `synchronous = NORMAL` in WAL mode, the setting SQLite recommends for
it, never corrupts the file; after a power cut or a crash of the system (not of the server)
it can lose the last transactions before it, a fraction of a second. A person who signed
up or added a passkey in that instant would have it on their device and not on the server.
Fewer commits per sign-in (the session pushed back at most once a minute, the counter of a
synced passkey that stays at zero not rewritten) would raise the ceiling with `FULL` too.
Either is a decision, and neither is made here.

## What the first runs found: "database is locked"

The first runs, on seedling 0.12.4 as released, did not get through the fill. Eight
sign-ups at once on one processor, or sixteen on twelve, and some requests waited out
SQLite's five-second busy timeout and answered **500, "database is locked"**: the file was in
rollback-journal mode, where a reader stops a writer from committing. A second, rarer case
failed at once: a transaction that reads, then writes, when another connection wrote in
between.

The store now puts a SQLite file in **WAL mode** and starts its write transactions with
**`BEGIN IMMEDIATE`** (`brigid-store`, `EncryptedStore::connect` and `begin_write`). On the
same test (300 sign-ups sixteen at once, then 30 sign-ins to a site per second for 30 s,
one processor):

| Store | Requests failed | Statements over 1 s | Sign-ups per second | Sign-in p95 at 30/s |
| --- | --- | --- | --- | --- |
| 0.12.4, rollback journal | the fill stops (500) | 12 to 18 | — | — |
| WAL, `BEGIN IMMEDIATE`, `synchronous = FULL` (this change) | 0 | 42 to 52 | 15.6 to 16.6 | 14.3 to 15.1 ms |
| the same, `synchronous = NORMAL` (not taken) | 0 | 0 | 185 | 2.3 ms |
| one connection only, `synchronous = FULL` (not taken) | 0 | 0 | 16.4 | 15.1 ms |

What remains slow is the disk: with `synchronous = FULL` every commit waits for it, and a
sign-up writes about fifteen times. In WAL mode `NORMAL` would be twelve times faster for
sign-ups, and loses, after a power cut (not after a crash of the server), the last
transactions before it: a sign-up or a passkey just added could be gone while the device
keeps the passkey. That is a choice for the owner, not made here: seedling's peak holds
with `FULL`, grove's does not on this disk (above).
