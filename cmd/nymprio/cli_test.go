package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apeirs/nymprio/aggregator"
	"github.com/apeirs/nymprio/internal/fakes"
	"github.com/apeirs/nymprio/nym"
	"github.com/apeirs/nymprio/rpc"
	"github.com/apeirs/nymprio/task"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// harness runs commands against an in-memory mixnet with a fake clock.
type harness struct {
	t        *testing.T
	mn       *fakes.Mixnet
	mu       sync.Mutex
	clock    time.Time
	conns    map[string][]*fakes.Client // aggregator address -> its clients over time
	sessions []*fakes.Client
	failDial bool
}

const (
	leaderAddr = "LeadIdent.LeadEnc@GwA"
	helperAddr = "HelpIdent.HelpEnc@GwB"
)

func newHarness(t *testing.T) *harness {
	return &harness{t: t, mn: fakes.New(), clock: time.Date(2026, 11, 13, 10, 0, 0, 0, time.UTC), conns: map[string][]*fakes.Client{}}
}

func (h *harness) now() time.Time { h.mu.Lock(); defer h.mu.Unlock(); return h.clock }
func (h *harness) set(t time.Time) {
	h.mu.Lock()
	h.clock = t
	h.mu.Unlock()
}

// addrFor maps an aggregator's Nym home to its fixed address.
func addrFor(home string) string {
	if strings.Contains(home, "helper") {
		return helperAddr
	}
	return leaderAddr
}

func (h *harness) env() (*env, *lockedBuf, *lockedBuf) {
	out, errb := &lockedBuf{}, &lockedBuf{}
	short := rpc.Policy{Surbs: 5, Attempt: 300 * time.Millisecond, Attempts: 3}
	return &env{
		stdout: out, stderr: errb,
		dial: func(ctx context.Context, bin, home string, log func(string)) (nym.Transport, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			if h.failDial {
				return nil, fmt.Errorf("gateway unreachable")
			}
			if home != "" {
				a := addrFor(home)
				c := h.mn.NewClientAt(a)
				h.conns[a] = append(h.conns[a], c)
				return c, nil
			}
			c := h.mn.NewClient()
			h.sessions = append(h.sessions, c)
			return c, nil
		},
		initNym: func(ctx context.Context, bin, home string) (string, error) {
			return addrFor(home), os.MkdirAll(home, 0o700)
		},
		now:      h.now,
		tick:     2 * time.Millisecond,
		retry:    10 * time.Millisecond,
		call:     short,
		collect:  rpc.Policy{Surbs: 5, Attempt: 2 * time.Second, Attempts: 2},
		peer:     rpc.Policy{Surbs: 5, Attempt: 200 * time.Millisecond, Attempts: 3},
		aggEvery: 20 * time.Millisecond,
	}, out, errb
}

type result struct {
	code      int
	out, errs string
}

func (h *harness) run(args ...string) result {
	h.t.Helper()
	e, out, errb := h.env()
	code := run(context.Background(), args, e)
	return result{code, out.String(), errb.String()}
}

func (h *harness) want(r result, code int, substr string) {
	h.t.Helper()
	if r.code != code || !strings.Contains(r.out+r.errs, substr) {
		h.t.Fatalf("exit %d (want %d), want %q in:\n%s\n%s", r.code, code, substr, r.out, r.errs)
	}
}

// serve runs `nymprio serve` in the background until the test ends.
func (h *harness) serve(dir string) (*lockedBuf, func()) {
	e, _, errb := h.env()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- run(ctx, []string{"serve", "--dir", dir}, e) }()
	stop := func() {
		cancel()
		if c := <-done; c != exitOK {
			h.t.Errorf("serve %s exited %d:\n%s", dir, c, errb.String())
		}
	}
	return errb, stop
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 1000; i++ {
		if f() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("timed out waiting for " + what)
}

// setup makes a leader, a helper and a collector and a histogram task.
func (h *harness) setup(work string, minBatch string) (leader, helper, taskFile, keys string) {
	h.t.Helper()
	leader, helper = filepath.Join(work, "leader"), filepath.Join(work, "helper")
	keys = filepath.Join(work, "collector.json")
	h.want(h.run("init", "--dir", leader, "--role", "leader"), exitOK, leaderAddr)
	h.want(h.run("init", "--dir", helper, "--role", "helper"), exitOK, "helper.pub.json")
	h.want(h.run("init", "--dir", helper, "--role", "helper"), exitUsage, "not empty")
	h.want(h.run("collector-keys", "--out", keys), exitOK, "collector.pub.json")
	h.want(h.run("collector-keys", "--out", keys), exitUsage, "exists")
	r := h.run("task", "--dir", leader, "--helper", filepath.Join(helper, aggregator.HelperPub),
		"--collector", filepath.Join(work, "collector.pub.json"), "--title", "Which OS do you run nym-client on?",
		"--bucket", "linux", "--bucket", "macos", "--bucket", "windows", "--window", "1h", "--min-batch", minBatch, "--end", "48h")
	h.want(r, exitOK, "fingerprint:")
	h.want(h.run("task", "--dir", leader, "--helper", filepath.Join(helper, aggregator.HelperPub),
		"--collector", filepath.Join(work, "collector.pub.json"), "--title", "x", "--count", "--end", "48h"), exitUsage, "already has a task")
	h.want(h.run("join", "--dir", helper, filepath.Join(leader, aggregator.BundleFile)), exitOK, "joined task")
	taskFile = filepath.Join(leader, aggregator.TaskFile)
	tl, _ := os.ReadFile(taskFile)
	th, _ := os.ReadFile(filepath.Join(helper, aggregator.TaskFile))
	if !bytes.Equal(tl, th) {
		h.t.Fatal("leader and helper hold different task files")
	}
	return
}

func TestEndToEnd(t *testing.T) {
	h := newHarness(t)
	work := t.TempDir()
	leader, helper, taskFile, keys := h.setup(work, "4")
	tk, err := task.Load(taskFile)
	if err != nil {
		t.Fatal(err)
	}
	h.want(h.run("show", taskFile), exitOK, tk.Fingerprint())
	lerr, lstop := h.serve(leader)
	herr, hstop := h.serve(helper)
	defer hstop()
	defer lstop()
	waitFor(t, "aggregators online", func() bool { return h.mn.Online(leaderAddr) && h.mn.Online(helperAddr) })

	h.set(h.now().Add(10 * time.Minute))
	votes := []string{"linux", "LINUX", "macos", "linux", "windows"}
	for _, v := range votes {
		h.want(h.run("report", taskFile, "--value", v), exitOK, "report stored by the leader")
	}
	h.want(h.run("report", taskFile, "--value", "beos"), exitUsage, "not one of the buckets")
	h.want(h.run("report", taskFile, "--value", "1"), exitUsage, "not one of the buckets")
	// A lost upload answer: the client resends the identical report and the
	// leader stores it once.
	h.mn.LoseReplies(1)
	h.want(h.run("report", taskFile, "--value", "macos"), exitOK, "earlier copy had already arrived")
	waitFor(t, "helper to check every report", func() bool { return strings.Contains(herr.String(), "valid") })
	h.want(h.run("status", taskFile), exitOK, "open")
	h.want(h.run("collect", taskFile, "--keys", keys), exitRefused, "can be collected yet")
	h.want(h.run("collect", taskFile, "--keys", keys, "--window", "2026-11-13T10:30:00Z"), exitRefused, "use --wait")

	// The leader's nym-client dies; serve starts a new one at the same address.
	h.mu.Lock()
	first := h.conns[leaderAddr][0]
	h.mu.Unlock()
	first.Fail()
	waitFor(t, "leader restart", func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.clock = h.clock.Add(100 * time.Millisecond) // the restart backoff runs on the wall clock
		return len(h.conns[leaderAddr]) == 2 && h.mn.Online(leaderAddr)
	})
	if !strings.Contains(lerr.String(), "restarting it in") {
		t.Fatalf("leader log:\n%s", lerr.String())
	}
	h.want(h.run("report", taskFile, "--value", "windows"), exitOK, "stored")

	h.set(time.Date(2026, 11, 13, 11, 2, 0, 0, time.UTC))
	h.want(h.run("report", taskFile, "--value", "linux"), exitOK, "2026-11-13T11:00:00Z") // next window
	r := h.run("collect", taskFile, "--keys", keys)
	h.want(r, exitOK, "7 valid reports")
	for _, line := range []string{"linux            3", "macos            2", "windows          2"} {
		if !strings.Contains(r.out, line) {
			t.Fatalf("missing %q in\n%s", line, r.out)
		}
	}
	h.want(h.run("collect", taskFile, "--keys", keys, "--json"), exitOK, `"linux": 3`) // same request, same answer
	h.want(h.run("status", taskFile), exitOK, "released")
	// The next window has one report: under min_batch, nothing is released.
	h.set(time.Date(2026, 11, 13, 12, 3, 0, 0, time.UTC))
	h.want(h.run("collect", taskFile, "--keys", keys), exitRefused, "too_few")
	// Someone else's keys.
	other := filepath.Join(work, "other.json")
	h.want(h.run("collector-keys", "--out", other), exitOK, "")
	h.want(h.run("collect", taskFile, "--keys", other), exitUsage, "not this task's collector keys")

	// What an observer of each aggregator's traffic could link: every
	// report, status and collect came from its own throwaway client, every
	// one of them talked only to the leader, and each was closed (identity
	// deleted) after its one request.
	h.mu.Lock()
	sessions := append([]*fakes.Client(nil), h.sessions...)
	h.mu.Unlock()
	clients := map[string]bool{}
	for _, c := range sessions {
		if c.Closes == 0 {
			t.Fatalf("session %s left open", c.Address())
		}
		clients[c.Address()] = true
	}
	for _, hop := range h.mn.Hops() {
		if clients[hop.From] && hop.To != leaderAddr {
			t.Fatalf("a client sent to %s", hop.To)
		}
		if hop.To == helperAddr && hop.From != leaderAddr {
			t.Fatalf("the helper heard from %s", hop.From)
		}
	}
	if len(clients) != len(sessions) {
		t.Fatal("a mixnet address was reused across requests")
	}
	if !strings.Contains(lerr.String(), "released to the collector: 7 reports") {
		t.Fatalf("leader log:\n%s", lerr.String())
	}
	// No secrets in the logs.
	b, _ := os.ReadFile(filepath.Join(helper, aggregator.ConfigFile))
	var cfg aggregator.Config
	_ = json.Unmarshal(b, &cfg)
	for _, s := range []string{lerr.String(), herr.String()} {
		if strings.Contains(s, fmt.Sprintf("%x", cfg.HPKEPrivate)) {
			t.Fatal("helper key in a log")
		}
	}
}

func TestJoinChecksHelper(t *testing.T) {
	h := newHarness(t)
	work := t.TempDir()
	leader, _, _, _ := h.setup(work, "2")
	other := filepath.Join(work, "helper2")
	h.want(h.run("init", "--dir", other, "--role", "helper"), exitOK, "")
	// Same address (the fake maps every helper home to one), new key.
	h.want(h.run("join", "--dir", other, filepath.Join(leader, aggregator.BundleFile)), exitRefused, "names another helper")
	h.want(h.run("join", "--dir", leader, filepath.Join(leader, aggregator.BundleFile)), exitUsage, "not a helper directory")
	fi, err := os.Stat(filepath.Join(leader, aggregator.BundleFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("bundle mode %v %v", fi.Mode(), err)
	}
	fi, _ = os.Stat(filepath.Join(leader, aggregator.VerifyFile))
	if fi.Mode().Perm() != 0o600 {
		t.Fatal("verify key readable by others")
	}
}

func TestUsageAndNetworkErrors(t *testing.T) {
	h := newHarness(t)
	work := t.TempDir()
	leader, helper, taskFile, keys := h.setup(work, "2")
	h.want(h.run(), exitUsage, "nymprio:")
	h.want(h.run("frobnicate"), exitUsage, "unknown command")
	h.want(h.run("version"), exitOK, "nymprio "+version)
	h.want(h.run("report", taskFile), exitUsage, "--value")
	h.want(h.run("collect", taskFile), exitUsage, "--keys")
	h.want(h.run("init", "--dir", filepath.Join(work, "x"), "--role", "boss"), exitUsage, "leader|helper")
	h.want(h.run("task", "--dir", leader, "--title", "t"), exitUsage, "task needs")
	empty := filepath.Join(work, "l2")
	h.want(h.run("init", "--dir", empty, "--role", "leader"), exitOK, "")
	pub := filepath.Join(helper, aggregator.HelperPub)
	cpub := filepath.Join(work, "collector.pub.json")
	h.want(h.run("task", "--dir", empty, "--helper", pub, "--collector", cpub, "--title", "t", "--count", "--sum", "5", "--end", "1h"), exitUsage, "exactly one")
	h.want(h.run("task", "--dir", empty, "--helper", pub, "--collector", cpub, "--title", "t", "--count", "--min-batch", "1", "--end", "1h"), exitUsage, "min_batch")
	h.want(h.run("task", "--dir", empty, "--helper", pub, "--collector", cpub, "--title", "t", "--count", "--window", "30s", "--end", "1h"), exitUsage, "window must be")
	h.want(h.run("task", "--dir", empty, "--helper", pub, "--collector", cpub, "--title", "t", "--bucket", "a", "--end", "1h"), exitUsage, "measurement")
	h.want(h.run("task", "--dir", helper, "--helper", pub, "--collector", cpub, "--title", "t", "--count", "--end", "1h"), exitUsage, "not a leader directory")
	// Nobody serving: the report gives up after its retries.
	h.set(h.now().Add(time.Minute))
	h.want(h.run("report", taskFile, "--value", "linux"), exitNetwork, "no answer")
	// Outside the task.
	h.set(h.now().Add(72 * time.Hour))
	h.want(h.run("report", taskFile, "--value", "linux"), exitRefused, "takes reports from")
	h.mu.Lock()
	h.failDial = true
	h.mu.Unlock()
	h.want(h.run("serve", "--dir", leader), exitNetwork, "gateway unreachable")
	h.want(h.run("status", taskFile), exitNetwork, "gateway unreachable")
	_ = keys
}

// A long-running leader keeps working when the helper is down for a while:
// reports wait at the leader and are checked once the helper is back.
func TestHelperDowntime(t *testing.T) {
	h := newHarness(t)
	work := t.TempDir()
	leader, helper, taskFile, keys := h.setup(work, "2")
	lerr, lstop := h.serve(leader)
	defer lstop()
	waitFor(t, "leader online", func() bool { return h.mn.Online(leaderAddr) })
	h.set(h.now().Add(5 * time.Minute))
	for _, v := range []string{"linux", "macos", "macos"} {
		h.want(h.run("report", taskFile, "--value", v), exitOK, "stored")
	}
	waitFor(t, "a postponed aggregation", func() bool { return strings.Contains(lerr.String(), "aggregation postponed") })
	h.set(time.Date(2026, 11, 13, 11, 5, 0, 0, time.UTC))
	h.want(h.run("collect", taskFile, "--keys", keys), exitRefused, "helper_unavailable")
	_, hstop := h.serve(helper)
	defer hstop()
	r := h.run("collect", taskFile, "--keys", keys)
	h.want(r, exitOK, "3 valid reports")
	if !strings.Contains(r.out, "macos            2") {
		t.Fatal(r.out)
	}
}

func TestServeLock(t *testing.T) {
	h := newHarness(t)
	work := t.TempDir()
	leader, _, _, _ := h.setup(work, "2")
	_, stop := h.serve(leader)
	defer stop()
	waitFor(t, "leader online", func() bool { return h.mn.Online(leaderAddr) })
	// Without the lock the second serve would run (and fight the first over
	// its nym-client); give it a deadline so that shows as a failure here.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	e, out, errb := h.env()
	code := run(ctx, []string{"serve", "--dir", leader}, e)
	h.want(result{code, out.String(), errb.String()}, exitUsage, "already being served")
}
