package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apeirs/nymprio/aggregator"
	"github.com/apeirs/nymprio/client"
	"github.com/apeirs/nymprio/nym"
	"github.com/apeirs/nymprio/rpc"
	"github.com/apeirs/nymprio/task"
	"github.com/apeirs/nymprio/vdaf"
)

const version = "0.1.0"

// Exit codes.
const (
	exitOK      = 0
	exitRefused = 1 // an aggregator said no, or a check failed
	exitNetwork = 2 // no answer, Nym client trouble
	exitUsage   = 3
)

// env is everything the commands touch outside themselves, so tests can run
// them against an in-memory mixnet.
type env struct {
	stdout, stderr io.Writer
	// dial starts a Nym client: home "" = a new throwaway identity.
	dial    func(ctx context.Context, binary, home string, log func(string)) (nym.Transport, error)
	initNym func(ctx context.Context, binary, home string) (string, error)
	now     func() time.Time
	// tick is how often waitUntil looks at the wall clock.
	tick time.Duration
	// retry is the first wait before serve restarts a failed Nym client.
	retry time.Duration
	// call is how clients call the leader; collect is longer, since the
	// leader talks to the helper before it answers; peer is how the leader
	// calls the helper.
	call, collect, peer rpc.Policy
	aggEvery            time.Duration
}

func realEnv() *env {
	return &env{
		stdout: os.Stdout, stderr: os.Stderr,
		dial: func(ctx context.Context, binary, home string, log func(string)) (nym.Transport, error) {
			bin, err := nym.FindBinary(binary)
			if err != nil {
				return nil, err
			}
			sctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			c, err := nym.Start(sctx, nym.Options{Binary: bin, Home: home})
			if err != nil {
				return nil, err
			}
			log(fmt.Sprintf("Nym client ready in %.1fs", c.Startup.Seconds()))
			return c, nil
		},
		initNym: func(ctx context.Context, binary, home string) (string, error) {
			bin, err := nym.FindBinary(binary)
			if err != nil {
				return "", err
			}
			ictx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			return nym.Init(ictx, nym.Options{Binary: bin, Home: home})
		},
		now:      time.Now,
		tick:     5 * time.Second,
		retry:    10 * time.Second,
		call:     rpc.Policy{Surbs: 10, Attempt: 40 * time.Second, Attempts: 3},
		collect:  rpc.Policy{Surbs: 10, Attempt: 3 * time.Minute, Attempts: 3},
		peer:     rpc.Policy{Surbs: 10, Attempt: 45 * time.Second, Attempts: 3},
		aggEvery: 30 * time.Second,
	}
}

const usage = `nymprio: private aggregate statistics over the Nym mixnet (Prio3, two aggregators)

Aggregators (two operators who don't share data):
  nymprio init --dir DIR --role leader|helper          make the aggregator's Nym identity (helper: also its key)
  nymprio task --dir LEADER --helper HELPER.pub.json --collector COLLECTOR.pub.json
               --title T (--count | --sum MAX | --bucket A --bucket B ...)
               --window 1h --min-batch 10 [--start TIME] --end 30d     define the task (leader)
  nymprio join --dir HELPER BUNDLE.json               helper: take the task from the leader's bundle
  nymprio serve --dir DIR                              run the aggregator (leader or helper)
Collector (the one who reads the totals):
  nymprio collector-keys --out FILE                    make the collector's keys (FILE + FILE.pub.json)
  nymprio collect TASK.json --keys FILE [--window last|TIME] [--json]   release and open one window
Clients:
  nymprio report TASK.json --value V [--jitter 10m]   split V into shares and upload it
Anyone:
  nymprio status TASK.json                             per-window counts at the leader
  nymprio show TASK.json                               print the task and its fingerprint
  nymprio version

Every report, status and collect starts its own throwaway Nym client (a new mixnet
identity) and deletes it after. Needs Nym's nym-client release binary:
--nym-client PATH, $NYMPRIO_NYM_CLIENT or $PATH.
Exit codes: 0 ok, 1 refused or check failed, 2 network trouble, 3 usage.
`

func run(ctx context.Context, args []string, e *env) int {
	if len(args) == 0 {
		fmt.Fprint(e.stderr, usage)
		return exitUsage
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "init":
		return cmdInit(ctx, rest, e)
	case "task":
		return cmdTask(rest, e)
	case "join":
		return cmdJoin(rest, e)
	case "serve":
		return cmdServe(ctx, rest, e)
	case "collector-keys":
		return cmdCollectorKeys(rest, e)
	case "report":
		return cmdReport(ctx, rest, e)
	case "status":
		return cmdStatus(ctx, rest, e)
	case "collect":
		return cmdCollect(ctx, rest, e)
	case "show":
		return cmdShow(rest, e)
	case "version", "--version", "-v":
		fmt.Fprintln(e.stdout, "nymprio", version)
		return exitOK
	case "help", "-h", "--help":
		fmt.Fprint(e.stdout, usage)
		return exitOK
	}
	fmt.Fprintf(e.stderr, "unknown command %q\n\n%s", cmd, usage)
	return exitUsage
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func newFlags(name string, e *env) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	return fs
}

// parse allows flags after positional arguments (nymprio report task.json --value 3).
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

// waitUntil returns once the wall clock reaches t. It checks the clock every
// tick instead of setting one long timer: Go timers run on the monotonic
// clock, which stops while a laptop sleeps, so a long timer would fire late.
func waitUntil(ctx context.Context, e *env, t time.Time) error {
	for e.now().Before(t) {
		d := t.Sub(e.now())
		if d > e.tick {
			d = e.tick
		}
		tm := time.NewTimer(d)
		select {
		case <-tm.C:
		case <-ctx.Done():
			tm.Stop()
			return ctx.Err()
		}
	}
	return nil
}

func logger(e *env) func(string) {
	return func(s string) { fmt.Fprintf(e.stderr, "%s  %s\n", e.now().Format("15:04:05"), s) }
}

// parseWhen reads "now", an RFC 3339 time, or a duration from base.
func parseWhen(s string, base time.Time) (time.Time, error) {
	if s == "now" {
		return base, nil
	}
	if d, err := time.ParseDuration(s); err == nil {
		if d <= 0 {
			return time.Time{}, fmt.Errorf("%q: duration must be positive", s)
		}
		return base.Add(d), nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q is neither a duration (30d is 720h) nor an RFC 3339 time", s)
	}
	return t, nil
}

func fail(e *env, code int, a ...any) int {
	fmt.Fprintln(e.stderr, a...)
	return code
}

func netCode(e *env, err error) int {
	var re *rpc.RemoteError
	if errors.As(err, &re) {
		fmt.Fprintf(e.stderr, "refused: %s (%s)\n", re.Msg, re.Code)
		return exitRefused
	}
	if errors.Is(err, context.Canceled) {
		fmt.Fprintln(e.stderr, "interrupted")
	} else {
		fmt.Fprintln(e.stderr, "error:", err)
	}
	return exitNetwork
}

func cmdInit(ctx context.Context, args []string, e *env) int {
	fs := newFlags("init", e)
	dir := fs.String("dir", "", "new aggregator directory (holds its Nym identity and keys: keep it private)")
	role := fs.String("role", "", "leader or helper")
	bin := fs.String("nym-client", "", "path to nym-client")
	if _, err := parse(fs, args); err != nil {
		return exitUsage
	}
	if *dir == "" || (*role != aggregator.RoleLeader && *role != aggregator.RoleHelper) {
		return fail(e, exitUsage, "usage: nymprio init --dir DIR --role leader|helper")
	}
	if ents, err := os.ReadDir(*dir); err == nil && len(ents) > 0 {
		return fail(e, exitUsage, *dir+" exists and is not empty")
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return fail(e, exitUsage, err)
	}
	_ = os.Chmod(*dir, 0o700)
	log := logger(e)
	log("creating the " + *role + "'s Nym identity (it stays in " + filepath.Join(*dir, aggregator.NymHome) + ")")
	addr, err := e.initNym(ctx, *bin, filepath.Join(*dir, aggregator.NymHome))
	if err != nil {
		return fail(e, exitNetwork, "nym:", err)
	}
	cfg := aggregator.Config{Role: *role, Address: addr}
	if *role == aggregator.RoleHelper {
		if cfg.HPKEPublic, cfg.HPKEPrivate, err = task.NewHPKEKey(); err != nil {
			return fail(e, exitUsage, err)
		}
	}
	if err := task.WriteSecret(filepath.Join(*dir, aggregator.ConfigFile), cfg); err != nil {
		return fail(e, exitUsage, err)
	}
	fmt.Fprintf(e.stdout, "%s ready in %s\n  Nym address: %s\n", *role, *dir, addr)
	if *role == aggregator.RoleHelper {
		pub := filepath.Join(*dir, aggregator.HelperPub)
		if err := task.WriteJSON(pub, aggregator.HelperInfo{Address: addr, Key: cfg.HPKEPublic}); err != nil {
			return fail(e, exitUsage, err)
		}
		fmt.Fprintf(e.stdout, "next: send %s to the leader (it is public), then run `nymprio join` with the bundle you get back\n", pub)
	} else {
		fmt.Fprintf(e.stdout, "next: get the helper's helper.pub.json and the collector's public key, then run `nymprio task --dir %s ...`\n", *dir)
	}
	return exitOK
}

func cmdCollectorKeys(args []string, e *env) int {
	fs := newFlags("collector-keys", e)
	out := fs.String("out", "", "secret key file to write (the public half goes to FILE.pub.json)")
	if _, err := parse(fs, args); err != nil || *out == "" {
		return fail(e, exitUsage, "usage: nymprio collector-keys --out FILE")
	}
	k, err := task.NewCollectorKeys()
	if err != nil {
		return fail(e, exitUsage, err)
	}
	if err := task.WriteSecret(*out, k); err != nil {
		return fail(e, exitUsage, err)
	}
	pub := strings.TrimSuffix(*out, ".json") + ".pub.json"
	if err := task.WriteJSON(pub, k.Public()); err != nil {
		return fail(e, exitUsage, err)
	}
	fmt.Fprintf(e.stdout, "collector keys in %s (secret: it opens the totals)\npublic half: %s (give it to the leader)\n", *out, pub)
	return exitOK
}

func cmdTask(args []string, e *env) int {
	fs := newFlags("task", e)
	dir := fs.String("dir", "", "the leader's directory")
	helper := fs.String("helper", "", "the helper's helper.pub.json")
	coll := fs.String("collector", "", "the collector's public key file")
	title := fs.String("title", "", "what is being measured (clients see it)")
	count := fs.Bool("count", false, "measure yes/no (the total is how many said yes)")
	sum := fs.Uint64("sum", 0, "measure an integer 0..MAX (the total is the sum)")
	var buckets multi
	fs.Var(&buckets, "bucket", "a histogram bucket (repeat; the total is a count per bucket)")
	win := fs.Duration("window", time.Hour, "batch window: one total per window")
	minBatch := fs.Int("min-batch", 10, "a window's total is released only with at least this many valid reports")
	start := fs.String("start", "now", "when the first window starts: now, RFC 3339 time, or a duration from now")
	end := fs.String("end", "", "when the task ends: RFC 3339 time or a duration from the start")
	if _, err := parse(fs, args); err != nil {
		return exitUsage
	}
	if *dir == "" || *helper == "" || *coll == "" || *title == "" || *end == "" {
		return fail(e, exitUsage, "task needs --dir, --helper, --collector, --title, one of --count/--sum/--bucket, and --end")
	}
	var spec vdaf.Spec
	kinds := 0
	if *count {
		spec, kinds = vdaf.Spec{Kind: vdaf.Count}, kinds+1
	}
	if *sum > 0 {
		spec, kinds = vdaf.Spec{Kind: vdaf.Sum, Max: *sum}, kinds+1
	}
	if len(buckets) > 0 {
		spec, kinds = vdaf.Spec{Kind: vdaf.Histogram, Buckets: buckets}, kinds+1
	}
	if kinds != 1 {
		return fail(e, exitUsage, "pick exactly one of --count, --sum MAX, --bucket")
	}
	var cfg aggregator.Config
	if err := task.ReadJSON(filepath.Join(*dir, aggregator.ConfigFile), &cfg); err != nil || cfg.Role != aggregator.RoleLeader {
		return fail(e, exitUsage, *dir+" is not a leader directory (run `nymprio init --role leader` first)")
	}
	if _, err := os.Stat(filepath.Join(*dir, aggregator.TaskFile)); err == nil {
		return fail(e, exitUsage, *dir+" already has a task (one task per aggregator directory)")
	}
	var hi aggregator.HelperInfo
	if err := task.ReadJSON(*helper, &hi); err != nil {
		return fail(e, exitUsage, "--helper:", err)
	}
	var cp task.CollectorPublic
	if err := task.ReadJSON(*coll, &cp); err != nil {
		return fail(e, exitUsage, "--collector:", err)
	}
	now := e.now().UTC().Truncate(time.Second)
	st, err := parseWhen(*start, now)
	if err != nil {
		return fail(e, exitUsage, "--start:", err)
	}
	en, err := parseWhen(*end, st)
	if err != nil {
		return fail(e, exitUsage, "--end:", err)
	}
	t := &task.Task{V: task.Version, ID: task.NewID(), Title: *title, Measurement: spec,
		Leader: cfg.Address, Helper: hi.Address, HelperKey: hi.Key, CollectorKey: cp.Key, CollectorSign: cp.Sign,
		WindowSeconds: int64(win.Seconds()), MinBatch: *minBatch, Start: st.UTC().Truncate(time.Second), End: en.UTC().Truncate(time.Second)}
	if win.Truncate(time.Second) != *win {
		return fail(e, exitUsage, "--window must be whole seconds")
	}
	if err := t.Validate(); err != nil {
		return fail(e, exitUsage, err)
	}
	var vk [32]byte
	if _, err := rand.Read(vk[:]); err != nil {
		return fail(e, exitUsage, err)
	}
	tb, _ := json.Marshal(t)
	bundle := filepath.Join(*dir, aggregator.BundleFile)
	if err := task.WriteSecret(bundle, aggregator.Bundle{Task: tb, VerifyKey: vk[:]}); err != nil {
		return fail(e, exitUsage, err)
	}
	if err := writeVerifyKey(*dir, vk[:]); err != nil {
		return fail(e, exitUsage, err)
	}
	if err := t.Write(filepath.Join(*dir, aggregator.TaskFile)); err != nil {
		return fail(e, exitUsage, err)
	}
	fmt.Fprintf(e.stdout, "task created in %s\n", *dir)
	printTask(e.stdout, t)
	fmt.Fprintf(e.stdout, `
next:
  1. hand %s to the helper privately (it holds the secret both aggregators share), then delete it here
  2. publish %s (public) and its fingerprint for clients and the collector
  3. run: nymprio serve --dir %s
`, bundle, filepath.Join(*dir, aggregator.TaskFile), *dir)
	return exitOK
}

func writeVerifyKey(dir string, vk []byte) error {
	f, err := os.OpenFile(filepath.Join(dir, aggregator.VerifyFile), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(vk); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func cmdJoin(args []string, e *env) int {
	fs := newFlags("join", e)
	dir := fs.String("dir", "", "the helper's directory")
	pos, err := parse(fs, args)
	if err != nil || *dir == "" || len(pos) != 1 {
		return fail(e, exitUsage, "usage: nymprio join --dir HELPER BUNDLE.json")
	}
	var cfg aggregator.Config
	if err := task.ReadJSON(filepath.Join(*dir, aggregator.ConfigFile), &cfg); err != nil || cfg.Role != aggregator.RoleHelper {
		return fail(e, exitUsage, *dir+" is not a helper directory (run `nymprio init --role helper` first)")
	}
	if _, err := os.Stat(filepath.Join(*dir, aggregator.TaskFile)); err == nil {
		return fail(e, exitUsage, *dir+" already has a task")
	}
	var b aggregator.Bundle
	if err := task.ReadJSON(pos[0], &b); err != nil {
		return fail(e, exitUsage, err)
	}
	t, err := task.Parse(b.Task)
	if err != nil {
		return fail(e, exitUsage, err)
	}
	if len(b.VerifyKey) != 32 {
		return fail(e, exitUsage, "bundle: verify key must be 32 bytes")
	}
	if t.Helper != cfg.Address || string(t.HelperKey) != string(cfg.HPKEPublic) {
		return fail(e, exitRefused, "this task names another helper (its address or key is not this directory's)")
	}
	if err := writeVerifyKey(*dir, b.VerifyKey); err != nil {
		return fail(e, exitUsage, err)
	}
	if err := t.Write(filepath.Join(*dir, aggregator.TaskFile)); err != nil {
		return fail(e, exitUsage, err)
	}
	fmt.Fprintf(e.stdout, "joined task %s\n", t.ID[:16])
	printTask(e.stdout, t)
	fmt.Fprintf(e.stdout, "\ncheck the fingerprint with the leader, delete the bundle, then run: nymprio serve --dir %s\n", *dir)
	return exitOK
}

func printTask(w io.Writer, t *task.Task) {
	fmt.Fprintf(w, "  title:       %s\n", t.Title)
	switch t.Measurement.Kind {
	case vdaf.Count:
		fmt.Fprintf(w, "  measures:    count (yes/no)\n")
	case vdaf.Sum:
		fmt.Fprintf(w, "  measures:    sum of integers 0..%d\n", t.Measurement.Max)
	case vdaf.Histogram:
		fmt.Fprintf(w, "  measures:    histogram over %s\n", strings.Join(t.Measurement.Buckets, ", "))
	}
	fmt.Fprintf(w, "  windows:     %s each, %s to %s\n", t.Window(), t.Start.Format(time.RFC3339), t.End.Format(time.RFC3339))
	fmt.Fprintf(w, "  min batch:   %d valid reports per released total\n", t.MinBatch)
	fmt.Fprintf(w, "  leader:      %s\n", t.Leader)
	fmt.Fprintf(w, "  helper:      %s\n", t.Helper)
	fmt.Fprintf(w, "  fingerprint: %s\n", t.Fingerprint())
}

func loadTaskArg(fs *flag.FlagSet, args []string, e *env, use string) (*task.Task, int) {
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 {
		fmt.Fprintln(e.stderr, "usage:", use)
		return nil, exitUsage
	}
	t, err := task.Load(pos[0])
	if err != nil {
		fmt.Fprintln(e.stderr, err)
		return nil, exitUsage
	}
	return t, exitOK
}

func cmdShow(args []string, e *env) int {
	t, code := loadTaskArg(newFlags("show", e), args, e, "nymprio show TASK.json")
	if t == nil {
		return code
	}
	printTask(e.stdout, t)
	return exitOK
}

func cmdServe(ctx context.Context, args []string, e *env) int {
	fs := newFlags("serve", e)
	dir := fs.String("dir", "", "aggregator directory")
	once := fs.Bool("no-restart", false, "exit when the Nym client fails instead of restarting it")
	bin := fs.String("nym-client", "", "path to nym-client")
	if _, err := parse(fs, args); err != nil || *dir == "" {
		return fail(e, exitUsage, "usage: nymprio serve --dir DIR")
	}
	d, err := aggregator.OpenDir(*dir)
	if err != nil {
		return fail(e, exitUsage, err)
	}
	unlock, err := aggregator.Lock(*dir)
	if err != nil {
		return fail(e, exitUsage, err)
	}
	defer unlock()
	log := logger(e)
	var serve func(context.Context, *rpc.Mux) error
	if d.Config.Role == aggregator.RoleLeader {
		l, err := aggregator.OpenLeader(*dir)
		if err != nil {
			return fail(e, exitUsage, err)
		}
		l.Log, l.Policy, l.AggEvery = log, e.peer, e.aggEvery
		l.SetClock(e.now)
		a, p, r := l.Counts()
		log(fmt.Sprintf("leader for task %s (%s): %s valid, %d pending, %d rejected so far", d.Task.ID[:8], d.Task.Fingerprint(), aggregator.Plural(a, "report"), p, r))
		serve = l.Serve
	} else {
		h, err := aggregator.OpenHelper(*dir)
		if err != nil {
			return fail(e, exitUsage, err)
		}
		h.Log = log
		h.SetClock(e.now)
		w, n := h.Counts()
		log(fmt.Sprintf("helper for task %s (%s): %s over %s so far", d.Task.ID[:8], d.Task.Fingerprint(), aggregator.Plural(int(n), "valid report"), aggregator.Plural(w, "window")))
		serve = h.Serve
	}
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// A task runs for weeks: if nym-client dies or loses its gateway, start
	// it again (same identity, same address) instead of going deaf.
	home := filepath.Join(*dir, aggregator.NymHome)
	backoff := e.retry
	for started := false; ; started = true {
		tr, err := e.dial(sctx, *bin, home, log)
		if err != nil && !started {
			return fail(e, exitNetwork, "nym:", err)
		}
		if err == nil {
			if tr.Address() != d.Config.Address {
				tr.Close()
				return fail(e, exitUsage, "this Nym client's address is not the one the task names for this aggregator")
			}
			log("listening on " + tr.Address())
			mctx, mcancel := context.WithCancel(sctx)
			err = serve(mctx, rpc.New(mctx, tr, true, log))
			mcancel()
			tr.Close()
			if err == nil {
				return exitOK // stopped
			}
			backoff = e.retry
		}
		if sctx.Err() != nil {
			return exitOK
		}
		if *once {
			return fail(e, exitNetwork, "nym:", err)
		}
		log(fmt.Sprintf("Nym client trouble (%v); restarting it in %s", err, backoff))
		if waitUntil(sctx, e, e.now().Add(backoff)) != nil {
			return exitOK
		}
		if backoff < 5*time.Minute {
			backoff *= 2
		}
	}
}

// session starts a throwaway Nym client for one request.
func session(ctx context.Context, e *env, bin string, t *task.Task, what string) (*rpc.Mux, func(), error) {
	log := logger(e)
	log("task fingerprint " + t.Fingerprint() + " (compare it with the one the task's owner published)")
	log("starting a new Nym client (throwaway identity) for: " + what)
	tr, err := e.dial(ctx, bin, "", log)
	if err != nil {
		return nil, nil, err
	}
	mctx, cancel := context.WithCancel(ctx)
	m := rpc.New(mctx, tr, false, log)
	return m, func() { cancel(); tr.Close(); log("Nym client stopped, its identity deleted") }, nil
}

func cmdReport(ctx context.Context, args []string, e *env) int {
	fs := newFlags("report", e)
	val := fs.String("value", "", "the measurement (count: yes/no; sum: an integer; histogram: a bucket name)")
	jitter := fs.Duration("jitter", 0, "wait a random time up to this before sending (spreads out reports sent by timers)")
	bin := fs.String("nym-client", "", "path to nym-client")
	t, code := loadTaskArg(fs, args, e, "nymprio report TASK.json --value V [--jitter 10m]")
	if t == nil {
		return code
	}
	v, err := t.VDAF()
	if err != nil {
		return fail(e, exitUsage, err)
	}
	m, err := vdaf.Parse(t.Measurement, *val)
	if err != nil {
		return fail(e, exitUsage, "--value:", err)
	}
	log := logger(e)
	if *jitter > 0 {
		d := client.Jitter(*jitter)
		log(fmt.Sprintf("waiting %s (jitter) before sending", d.Truncate(time.Second)))
		if waitUntil(ctx, e, e.now().Add(d)) != nil {
			return fail(e, exitNetwork, "interrupted")
		}
	}
	w, ok := t.WindowStart(e.now())
	if !ok {
		return fail(e, exitRefused, fmt.Sprintf("the task takes reports from %s to %s (by this computer's clock)",
			t.Start.Format(time.RFC3339), t.End.Format(time.RFC3339)))
	}
	r, err := client.MakeReport(t, v, m, w)
	if err != nil {
		return fail(e, exitUsage, err)
	}
	mux, done, err := session(ctx, e, *bin, t, "uploading one report")
	if err != nil {
		return fail(e, exitNetwork, "nym:", err)
	}
	defer done()
	p := e.call
	p.OnRetry = func(try int) { log(fmt.Sprintf("no answer yet, sending the same report again (try %d)", try)) }
	resp, err := client.Upload(ctx, mux, t, r, p)
	if err != nil {
		return netCode(e, err)
	}
	note := ""
	if resp.Repeat {
		note = " (an earlier copy had already arrived)"
	}
	fmt.Fprintf(e.stdout, "report stored by the leader for the window starting %s%s\n", time.Unix(w, 0).UTC().Format(time.RFC3339), note)
	return exitOK
}

func cmdStatus(ctx context.Context, args []string, e *env) int {
	fs := newFlags("status", e)
	bin := fs.String("nym-client", "", "path to nym-client")
	t, code := loadTaskArg(fs, args, e, "nymprio status TASK.json")
	if t == nil {
		return code
	}
	mux, done, err := session(ctx, e, *bin, t, "asking the leader for counts")
	if err != nil {
		return fail(e, exitNetwork, "nym:", err)
	}
	defer done()
	st, err := client.Status(ctx, mux, t, e.call)
	if err != nil {
		return netCode(e, err)
	}
	fmt.Fprintf(e.stdout, "task %s: %s\n", t.Fingerprint(), t.Title)
	if len(st.Windows) == 0 {
		fmt.Fprintln(e.stdout, "  no reports yet")
	}
	for _, w := range st.Windows {
		state := "open"
		if w.Collected {
			state = "released"
		} else if !time.Unix(st.Now, 0).Before(t.WindowEnd(w.Start)) {
			state = "ended"
		}
		fmt.Fprintf(e.stdout, "  %s  %-8s  %d valid  %d pending  %d rejected\n",
			time.Unix(w.Start, 0).UTC().Format("2006-01-02T15:04Z"), state, w.Accepted, w.Pending, w.Rejected)
	}
	return exitOK
}

func cmdCollect(ctx context.Context, args []string, e *env) int {
	fs := newFlags("collect", e)
	keys := fs.String("keys", "", "the collector's secret key file")
	win := fs.String("window", "last", "which window: last (the latest that has ended) or a time inside it (RFC 3339)")
	wait := fs.Bool("wait", false, "if the window is still open, wait until it may be collected")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	bin := fs.String("nym-client", "", "path to nym-client")
	t, code := loadTaskArg(fs, args, e, "nymprio collect TASK.json --keys FILE [--window last|TIME] [--wait] [--json]")
	if t == nil {
		return code
	}
	if *keys == "" {
		return fail(e, exitUsage, "collect needs --keys (the file from `nymprio collector-keys`)")
	}
	k, err := task.LoadCollectorKeys(*keys)
	if err != nil {
		return fail(e, exitUsage, err)
	}
	if pub := k.Public(); string(pub.Key) != string(t.CollectorKey) || string(pub.Sign) != string(t.CollectorSign) {
		return fail(e, exitUsage, "these keys are not this task's collector keys")
	}
	v, err := t.VDAF()
	if err != nil {
		return fail(e, exitUsage, err)
	}
	var w int64
	if *win == "last" {
		// The latest window whose total may be released now.
		at := e.now().Add(-task.CollectGrace)
		if !at.Before(t.End) {
			at = t.End.Add(-time.Second)
		}
		var ok bool
		w, ok = t.WindowStart(at)
		if ok && e.now().Before(t.WindowEnd(w).Add(task.CollectGrace)) {
			w -= t.WindowSeconds
			ok = t.ValidWindow(w)
		}
		if !ok {
			return fail(e, exitRefused, "no window of this task can be collected yet")
		}
	} else {
		at, err := time.Parse(time.RFC3339, *win)
		if err != nil {
			return fail(e, exitUsage, "--window: last or an RFC 3339 time")
		}
		var ok bool
		if w, ok = t.WindowStart(at); !ok {
			return fail(e, exitUsage, "--window: that time is outside the task")
		}
	}
	ready := t.WindowEnd(w).Add(task.CollectGrace)
	if e.now().Before(ready) {
		if !*wait {
			return fail(e, exitRefused, "the window starting "+time.Unix(w, 0).UTC().Format(time.RFC3339)+" may be collected from "+ready.UTC().Format(time.RFC3339)+" (use --wait)")
		}
		logger(e)("waiting until " + ready.UTC().Format(time.RFC3339))
		if waitUntil(ctx, e, ready) != nil {
			return fail(e, exitNetwork, "interrupted")
		}
	}
	mux, done, err := session(ctx, e, *bin, t, "collecting one window")
	if err != nil {
		return fail(e, exitNetwork, "nym:", err)
	}
	defer done()
	p := e.collect
	log := logger(e)
	p.OnRetry = func(try int) { log(fmt.Sprintf("no answer yet, sending the same collect request again (try %d)", try)) }
	res, err := client.Collect(ctx, mux, t, v, k, w, p)
	if err != nil {
		var re *rpc.RemoteError
		if errors.As(err, &re) || errors.Is(err, context.Canceled) || errors.Is(err, rpc.ErrNoAnswer) {
			return netCode(e, err)
		}
		return fail(e, exitRefused, "collection rejected:", err)
	}
	if *asJSON {
		out := map[string]any{"task": t.ID, "window_start": time.Unix(w, 0).UTC().Format(time.RFC3339),
			"window_end": t.WindowEnd(w).UTC().Format(time.RFC3339), "reports": res.Reports, "kind": t.Measurement.Kind}
		if t.Measurement.Kind == vdaf.Histogram {
			h := map[string]uint64{}
			for i, b := range t.Measurement.Buckets {
				h[b] = res.Values[i]
			}
			out["histogram"] = h
		} else {
			out["total"] = res.Values[0]
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Fprintln(e.stdout, string(b))
		return exitOK
	}
	fmt.Fprintf(e.stdout, "%s\nwindow %s to %s: %d valid reports\n", t.Title, time.Unix(w, 0).UTC().Format(time.RFC3339),
		t.WindowEnd(w).UTC().Format(time.RFC3339), res.Reports)
	switch t.Measurement.Kind {
	case vdaf.Count:
		fmt.Fprintf(e.stdout, "  yes: %d of %d\n", res.Values[0], res.Reports)
	case vdaf.Sum:
		fmt.Fprintf(e.stdout, "  sum: %d (mean %.2f)\n", res.Values[0], float64(res.Values[0])/float64(res.Reports))
	case vdaf.Histogram:
		for i, b := range t.Measurement.Buckets {
			fmt.Fprintf(e.stdout, "  %-16s %d\n", b, res.Values[i])
		}
	}
	return exitOK
}
