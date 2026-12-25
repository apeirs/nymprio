# nymprio

Private aggregate statistics over the [Nym mixnet](https://nym.com): learn how many of your users do something,
without learning anything about any one of them, and without a server that sees who sent what.

`nymprio` is for a project that wants numbers but whose users (rightly) refuse telemetry: which OS people run your
client on, how many hit a given error this week, the average sync time, how many would use a feature. Each user's
answer is split into two secret shares that mean nothing on their own. Two aggregators run by different people
check and add the shares, and the person who asked gets one total per time window, never a single answer.

It is the [Prio](https://crypto.stanford.edu/prio/) design (Corrigan-Gibbs and Boneh, 2017) as the IETF
standardised it: **Prio3** from the CFRG's VDAF draft (draft-irtf-cfrg-vdaf-13, via Cloudflare's
[circl](https://github.com/cloudflare/circl) `vdaf/prio3`), in a two-aggregator flow modelled on the IETF DAP
protocol. That is the scheme behind Firefox's private telemetry and ISRG's Divvi Up. What `nymprio` changes is the
network: every party is a Nym address.

```
$ nymprio report task.json --value linux
10:50:30  task fingerprint f510-f170-af20-af00-6e76 (compare it with the one the task's owner published)
10:50:30  starting a new Nym client (throwaway identity) for: uploading one report
10:50:33  Nym client ready in 2.2s
report stored by the leader for the window starting 2026-11-13T09:50:02Z
10:50:35  Nym client stopped, its identity deleted

$ nymprio collect task.json --keys collector.json
11:07:13  task fingerprint f510-f170-af20-af00-6e76 (compare it with the one the task's owner published)
11:07:13  starting a new Nym client (throwaway identity) for: collecting one window
11:07:15  Nym client ready in 1.8s
Which OS do you run nym-client on?
window 2026-11-13T09:50:02Z to 2026-11-13T10:05:02Z: 12 valid reports
  linux            7
  macos            3
  windows          2
11:07:20  Nym client stopped, its identity deleted
```

(From the live run in `examples/`: 15 reports from 15 throwaway Nym identities, two aggregators on two Nym
addresses, on Nym mainnet. The leader saw 15 uploads from 15 strangers; neither it nor the helper ever saw a
value.)

## Why the mixnet

Prio's maths hides the *value* in a report: neither aggregator alone learns anything about it, as long as the two
don't pool their shares. It hides nothing about the *sender*. Over plain HTTPS the leader sees each report's IP and
timing, which is often worse than the value. DAP solves this with an OHTTP relay in front of the leader: one more
company, which sees every client IP and has to be trusted not to talk to the leader.

The mixnet replaces that relay with no trusted party:

- Each report goes out from **its own throwaway Nym identity**, deleted afterwards, and the leader answers through
  single-use reply blocks (SURBs). The leader never learns an IP or a Nym address, and two reports from the same
  user look like two strangers.
- Packets cross three mix layers with random delays and cover traffic, so the leader can't line up "this user went
  online at 10:50:30" with "a report arrived at 10:50:33" as easily. `--jitter` adds a random wait on top for
  reports sent by timers.
- **The aggregators need no public endpoint.** Leader and helper are Nym addresses: no domain, no open port, no
  TLS certificate, no hosting. A volunteer can run the helper from a laptop at home, and the helper only ever talks
  to the leader (its messages are MAC'd; anything else is refused).

## How it works

1. **Set-up.** The helper and the leader each create a Nym identity (`init`); the helper also makes an HPKE key.
   The collector (whoever reads the totals) makes an HPKE key and an Ed25519 signing key (`collector-keys`). The
   leader writes the task (`task`): the question, the measurement type, the window length, the minimum batch, both
   aggregators' addresses and keys, the collector's public keys. `task.json` is public and has a short fingerprint
   (`f510-f170-af20-af00-6e76`) for people to compare. The helper takes the task and the shared VDAF verify key
   from a bundle the leader sends it privately (`join`).
2. **Report.** The client encodes its value (count: yes/no; sum: an integer up to `max`; histogram: one bucket),
   splits it into two shares with a zero-knowledge proof that the value is valid, seals the helper's share to the
   helper's HPKE key (bound to the task, report id, window and public share), and uploads both from a throwaway
   Nym identity. The leader can't read the helper's share; moving it to another report makes it fail to open.
3. **Aggregate.** Every 30 s the leader sends a job of pending reports to the helper over the mixnet. Both run the
   proof check on both prep shares (circl's `PrepNext` doesn't verify the proof, so each side runs `Decide` itself),
   and each adds the valid reports' output shares to its running share for that window. A report that fails the
   proof is rejected by both. Report ids are spent once.
4. **Collect.** After a window ends (plus a 2-minute grace for reports in flight) the collector sends a signed
   collect request. Each aggregator checks the signature, that the window has ended, and that it holds at least
   `min-batch` valid reports; the two compare the count and a checksum of the report ids, so they can't release
   totals over different batches; then each seals its share to the collector. The collector checks both shares
   cover the same batch, opens them and adds them. **Each window is released once.** A repeated collect (the nonce
   is derived from the collector's key) gets the same stored answer, so a lost reply doesn't cost the window;
   any other collect for that window is refused.

## Install

You need Go 1.26+ and Nym's `nym-client` release binary
([nymtech/nym releases](https://github.com/nymtech/nym/releases), the `nym-client` asset for your platform;
tested with `nym-binaries-v2026.19-fuqing`, nym-client 1.1.86, linux x86_64).

```sh
go install github.com/apeirs/nymprio/cmd/nymprio@latest
install -m 755 nym-client ~/.local/bin/                     # or anywhere on $PATH
export NYMPRIO_NYM_CLIENT=~/.local/bin/nym-client           # if it is not on $PATH
```

nym-client 1.1.86 refuses to start on the config its own `init` writes ("missing field
`credential_requests_database`"); nymprio adds the missing line before starting it.

## Usage

**Helper** (someone who will not share data with the leader):

```sh
nymprio init --dir helper --role helper          # send helper/helper.pub.json to the leader
nymprio join --dir helper helper-bundle.json     # check the fingerprint with the leader, then delete the bundle
nymprio serve --dir helper
```

**Collector** (reads the totals):

```sh
nymprio collector-keys --out collector.json      # send collector.pub.json to the leader; keep collector.json secret
```

**Leader:**

```sh
nymprio init --dir leader --role leader
nymprio task --dir leader --helper helper.pub.json --collector collector.pub.json \
  --title "Which OS do you run nym-client on?" --bucket linux --bucket macos --bucket windows \
  --window 24h --min-batch 50 --end 720h
nymprio serve --dir leader                       # send leader/helper-bundle.json to the helper privately, then delete it
```

Measurements: `--count` (yes/no), `--sum MAX` (an integer 0..MAX), or `--bucket A --bucket B ...` (a histogram).

**Clients** (your users, or your app on their behalf):

```sh
nymprio show task.json                           # question, measurement, windows, fingerprint
nymprio report task.json --value linux --jitter 10m
```

**Collector, after a window:**

```sh
nymprio collect task.json --keys collector.json                      # the latest window that can be collected
nymprio collect task.json --keys collector.json --window 2026-11-13T10:00:00Z --wait --json
nymprio status task.json                         # per-window counts at the leader, anyone can ask
```

- Aggregator directories hold the Nym identity, the verify key and the state: keep them private and backed up.
  Files are written 0600, state atomically. `serve` refuses to start twice on one directory.
- `serve` restarts nym-client if it dies or loses its gateway (same address, backoff 10 s to 5 min). State
  survives restarts; a job that was sent when the leader died is resent with the same id and the helper answers it
  from its cache instead of counting it twice.
- Exit status: 0 ok, 1 refused or a check failed, 2 network trouble, 3 usage.

## Threat model

**Privacy of a value.** As long as one of the two aggregators is honest (doesn't hand its shares to the other),
nobody learns anything about a single report beyond what the released total says. The collector learns one total
per window, over at least `min-batch` valid reports, and only once per window. The leader sees the public share and
its own share, which reveal nothing on their own.

**Privacy of a sender.** The leader never sees an IP or a reusable address: each report, status or collect uses a
new Nym identity. It sees when a report arrived (after mixnet delays and any `--jitter`) and which window it is for.

**Correctness.** The proof means a client can't submit an out-of-range value (two buckets at once, a sum above
`max`, a count of 7) to skew a total: both aggregators reject it. The checksum means the two aggregators can't
silently release shares over different sets of reports; the collector checks it again.

What it does **not** protect against:

- **Many reports from one person.** There is no client authentication, so anyone can send as many valid reports
  as they like, and a malicious leader can add its own. Each one counts once and has a valid value, so the damage
  is bounded per report, but a determined sender can move a total. Counting each user once needs an anonymous
  credential (a blind-signed token per user, as in nymballot) and is future work.
- **Colluding aggregators.** If leader and helper pool their state, they can read every report. Pick a helper who
  has a reason not to.
- **Small batches.** `min-batch` is a floor, not differential privacy. With 5 reports and a histogram, the total
  says a lot about each of the 5. Use a large minimum for anything sensitive; noise for differential privacy is
  future work.
- **Dropping reports.** Either aggregator can refuse to count reports or refuse to collect. The status counts make
  this visible, not impossible.
- **Timing with few users.** If you are the only user who reports at 03:00, mixnet delays don't hide that someone
  reported then. `--jitter` and long windows help.

## Limits

- **Two aggregators, one collector per task.** Not a multi-collector service.
- **One report per throwaway Nym client** costs 2-5 s to connect; fine for a daily report, not for a stream.
- **Small measurements.** Count, sum and histogram; no vectors yet. A job carries up to 100 reports.
- **Not audited.** Version 0.1.

## Proof it works (Nym mainnet, logs in `examples/`)

One task, 2026-11-13, nym-client 1.1.86: "Which OS do you run nym-client on?", a histogram over linux, macos and
windows, 15-minute windows, a minimum batch of 5. Leader and helper ran on two Nym addresses; every report, status
and collect ran its own throwaway Nym client. `live-aggregators.txt` is the leader's and the helper's side,
`live-clients.txt` the clients' and the collector's side in order, `live-task.json` the public task. Nothing is
edited apart from headers and the `---` lines that mark a stop or a kill; the aggregator directories and keys were
deleted after the run.

- **Window 1:** 12 reports from 12 throwaway identities in 65 s (each 3.8-8.4 s end to end). The leader sent them
  to the helper in 4 jobs; both checked every proof: 12 valid, 0 rejected. A status request in the window showed
  12 valid; a collect before the window ended was refused.
- **Restarts:** both `serve`s were stopped and started again on a new build mid-window, state kept (12 valid).
  A second `serve` on the helper's directory is refused ("already being served").
- **Collect:** after the window and its 2-minute grace, one collect through the mixnet, 7 s in all: linux 7,
  macos 3, windows 2 over 12 valid reports. Helper log: "sealed share released (12 reports)"; leader log: "released
  to the collector: 12 reports". The same collect again (`--json`) got the same totals (leader log: "repeated
  collect request answered again"); status then showed window 1 released. A collect signed with another
  collector's keys was refused.
- **Helper crash:** the helper's `nym-client` killed with SIGKILL (11:07:43); `serve` restarted it and was
  listening on the same address at 11:08:09. A report sent with `--jitter 1m` (it waited 57 s) then went through
  the whole path: stored by the leader, checked by the helper, valid.
- **Window 2:** 3 reports, under the minimum of 5. `collect --wait` waited for the window and its grace, then the
  leader refused it ("only 3 valid reports in this window, the task needs 5") without asking the helper.
- **Speed:** each step's Nym client was ready in 1.7-4.3 s; a report took 4-8 s end to end, a collect 7 s.

`go test ./task/` loads `live-task.json` and checks its fingerprint against the one in the logs.

## Tests

```sh
go test -race ./...              # no network: an in-memory mixnet with the same sender-anonymity contract, a fake nym-client
python3 examples/mutate.py       # breaks 30 guards one at a time; each must make a test fail
```

46 test functions, all offline. They cover:

- the whole flow through the CLI over the in-memory mixnet with a fake clock: init, task, join, serve, reports,
  status, collect (text and `--json`), a lost reply, the leader's nym-client dying and coming back, the next
  window, too few reports, the wrong collector keys, the helper being down for a while, and a second `serve` on
  one directory;
- who talks to whom, from the mixnet's own log: clients only reach the leader, the helper only hears from the
  leader, every request comes from its own address, and every throwaway client is closed;
- each party on its own against one that breaks the rules (`aggregator/distrust_test.go`): a leader asking the
  helper for an open window, a small batch, another batch or a second release; a scripted helper with the wrong
  MAC key, saying "valid" for a bad proof or a released window, or sending a share over another batch; a collector
  given mixed or small batches;
- tampered and moved shares, replays (twice in one job, again later), lost answers and crashes with a job on disk,
  state on disk (0600, atomic), the HPKE and MAC bindings field by field, and the wire limits;
- the request layer (`rpc`): identical resends, an answer that lands just before the client dies, a full request
  queue that must not block answers.

`go test -race`, `go vet` and `gofmt` are clean. `examples/mutations.txt` holds the last mutation run: all 30 are
caught. The first run caught 15 of 29: every rule is enforced by two or three parties, and tests with honest
parties hid one side's check being gone. `aggregator/distrust_test.go` closed those gaps (and found the double
count in bug 6 below).

Bugs found and fixed while building it:

1. The request layer could report "client stopped" for an answer that had already arrived.
2. A full request queue blocked the one goroutine that also delivers answers, so a busy leader could deadlock.
3. The leader's `serve` waited for its own aggregation loop before stopping it, so it never restarted a dead
   nym-client.
4. A helper answer for a window already released would have started that window's total again from zero.
5. Two `serve` processes on one directory (found live: they broke nym-client's database); `serve` now locks it.
6. A late report rejected after its window's release was counted twice in the leader's counts.

## License

MIT
