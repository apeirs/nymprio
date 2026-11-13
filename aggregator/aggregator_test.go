package aggregator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apeirs/nymprio/client"
	"github.com/apeirs/nymprio/internal/fakes"
	"github.com/apeirs/nymprio/rpc"
	"github.com/apeirs/nymprio/task"
	"github.com/apeirs/nymprio/vdaf"
	"github.com/apeirs/nymprio/wire"
)

const (
	leaderAddr = "LeadIdent.LeadEnc@GwA"
	helperAddr = "HelpIdent.HelpEnc@GwB"
)

var t0 = time.Date(2026, 11, 13, 10, 0, 0, 0, time.UTC)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) set(t time.Time)     { c.mu.Lock(); c.t = t; c.mu.Unlock() }
func (c *clock) add(d time.Duration) { c.set(c.now().Add(d)) }

type rig struct {
	t      *testing.T
	ctx    context.Context
	net    *fakes.Mixnet
	clk    *clock
	tk     *task.Task
	v      vdaf.VDAF
	keys   *task.CollectorKeys
	ld, hd string
	L      *Leader
	H      *Helper
	hconn  *fakes.Client
	hstop  context.CancelFunc
	hdone  chan struct{}
	vk     [32]byte
}

func newRig(t *testing.T, spec vdaf.Spec, minBatch int) *rig {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	r := &rig{t: t, ctx: ctx, net: fakes.New(), clk: &clock{t: t0.Add(5 * time.Minute)}}
	var err error
	if r.keys, err = task.NewCollectorKeys(); err != nil {
		t.Fatal(err)
	}
	hpub, hpriv, err := task.NewHPKEKey()
	if err != nil {
		t.Fatal(err)
	}
	cp := r.keys.Public()
	r.tk = &task.Task{V: task.Version, ID: task.NewID(), Title: "test", Measurement: spec, Leader: leaderAddr, Helper: helperAddr,
		HelperKey: hpub, CollectorKey: cp.Key, CollectorSign: cp.Sign, WindowSeconds: 3600, MinBatch: minBatch,
		Start: t0, End: t0.Add(48 * time.Hour)}
	if err := r.tk.Validate(); err != nil {
		t.Fatal(err)
	}
	r.v, _ = r.tk.VDAF()
	r.vk[0], r.vk[31] = 7, 9
	base := t.TempDir()
	r.ld, r.hd = filepath.Join(base, "leader"), filepath.Join(base, "helper")
	for _, d := range []struct {
		dir string
		cfg Config
	}{{r.ld, Config{Role: RoleLeader, Address: leaderAddr}}, {r.hd, Config{Role: RoleHelper, Address: helperAddr, HPKEPublic: hpub, HPKEPrivate: hpriv}}} {
		if err := os.MkdirAll(d.dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := task.WriteSecret(filepath.Join(d.dir, ConfigFile), d.cfg); err != nil {
			t.Fatal(err)
		}
		if err := r.tk.Write(filepath.Join(d.dir, TaskFile)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d.dir, VerifyFile), r.vk[:], 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r.openLeader()
	r.startHelper()
	return r
}

func (r *rig) openLeader() {
	r.t.Helper()
	l, err := OpenLeader(r.ld)
	if err != nil {
		r.t.Fatal(err)
	}
	l.SetClock(r.clk.now)
	l.Policy = rpc.Policy{Surbs: 5, Attempt: 200 * time.Millisecond, Attempts: 3}
	l.mux = rpc.New(r.ctx, r.net.NewClientAt(leaderAddr), false, nil)
	r.L = l
}

func (r *rig) startHelper() {
	r.t.Helper()
	h, err := OpenHelper(r.hd)
	if err != nil {
		r.t.Fatal(err)
	}
	h.SetClock(r.clk.now)
	r.H = h
	ctx, cancel := context.WithCancel(r.ctx)
	r.hconn = r.net.NewClientAt(helperAddr)
	r.hstop, r.hdone = cancel, make(chan struct{})
	go func() {
		defer close(r.hdone)
		_ = h.Serve(ctx, rpc.New(ctx, r.hconn, true, nil))
	}()
}

func (r *rig) stopHelper() {
	r.hstop()
	r.hconn.Close()
	<-r.hdone
}

func (r *rig) report(val string, at time.Time) *wire.Report {
	r.t.Helper()
	m, err := vdaf.Parse(r.tk.Measurement, val)
	if err != nil {
		r.t.Fatal(err)
	}
	w, ok := r.tk.WindowStart(at)
	if !ok {
		r.t.Fatal("outside task")
	}
	rep, err := client.MakeReport(r.tk, r.v, m, w)
	if err != nil {
		r.t.Fatal(err)
	}
	return rep
}

func (r *rig) upload(rep *wire.Report) *wire.Response {
	return r.L.Handle(r.ctx, &wire.Request{V: 1, Task: r.tk.ID, Type: wire.Upload, Req: rpc.NewReqID(), Report: rep})
}

func (r *rig) mustUpload(rep *wire.Report) {
	r.t.Helper()
	if resp := r.upload(rep); !resp.OK {
		r.t.Fatalf("upload refused: %s %s", resp.Code, resp.Error)
	}
}

func (r *rig) collectReq(w int64, nonce []byte) *wire.Request {
	return &wire.Request{V: 1, Task: r.tk.ID, Type: wire.Collect, Req: rpc.NewReqID(), Collect: &wire.CollectReq{Window: w, Nonce: nonce,
		Sig: ed25519.Sign(ed25519.PrivateKey(r.keys.SignPrivate), task.CollectMessage(r.tk.ID, w, nonce))}}
}

func (r *rig) collect(w int64) *wire.Response {
	return r.L.Handle(r.ctx, r.collectReq(w, client.CollectNonce(r.keys, r.tk.ID, w)))
}

func (r *rig) want(resp *wire.Response, code string) {
	r.t.Helper()
	if code == "" && !resp.OK {
		r.t.Fatalf("refused: %s %s", resp.Code, resp.Error)
	}
	if code != "" && (resp.OK || resp.Code != code) {
		r.t.Fatalf("got ok=%v code=%q (%s), want %q", resp.OK, resp.Code, resp.Error, code)
	}
}

func (r *rig) open(resp *wire.Response, w int64) *client.Result {
	r.t.Helper()
	if !resp.OK || resp.Collection == nil {
		r.t.Fatalf("collect refused: %s %s", resp.Code, resp.Error)
	}
	res, err := client.Open(r.tk, r.v, r.keys, w, resp.Collection)
	if err != nil {
		r.t.Fatal(err)
	}
	return res
}

func eq(a, b []uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestHistogramRoundTrip(t *testing.T) {
	r := newRig(t, vdaf.Spec{Kind: vdaf.Histogram, Buckets: []string{"linux", "mac", "windows"}}, 3)
	w0 := t0.Unix()
	for _, v := range []string{"linux", "linux", "mac", "linux", "windows"} {
		r.mustUpload(r.report(v, r.clk.now()))
	}
	r.clk.set(t0.Add(time.Hour + task.CollectGrace))
	res := r.open(r.collect(w0), w0)
	if res.Reports != 5 || !eq(res.Values, []uint64{3, 1, 1}) {
		t.Fatalf("got %d reports %v", res.Reports, res.Values)
	}
	// Released once: the same request again gets the same answer, any
	// other request (another nonce) is refused, late reports are refused.
	res2 := r.open(r.collect(w0), w0)
	if !eq(res2.Values, res.Values) {
		t.Fatal("repeat answered differently")
	}
	r.want(r.L.Handle(r.ctx, r.collectReq(w0, bytes.Repeat([]byte{1}, 16))), wire.CodeCollected)
	r.want(r.upload(r.report("mac", t0.Add(30*time.Minute))), wire.CodeWindow)
}

func TestCountAndSum(t *testing.T) {
	for _, tc := range []struct {
		spec vdaf.Spec
		vals []string
		want uint64
	}{
		{vdaf.Spec{Kind: vdaf.Count}, []string{"yes", "no", "yes", "yes"}, 3},
		{vdaf.Spec{Kind: vdaf.Sum, Max: 1000}, []string{"10", "0", "1000", "7"}, 1017},
	} {
		r := newRig(t, tc.spec, 2)
		for _, v := range tc.vals {
			r.mustUpload(r.report(v, r.clk.now()))
		}
		if err := r.L.Aggregate(r.ctx, nil); err != nil { // the periodic path
			t.Fatal(err)
		}
		r.clk.set(t0.Add(time.Hour + task.CollectGrace))
		res := r.open(r.collect(t0.Unix()), t0.Unix())
		if res.Reports != uint64(len(tc.vals)) || res.Values[0] != tc.want {
			t.Fatalf("%s: %d reports, total %v", tc.spec.Kind, res.Reports, res.Values)
		}
	}
}

func TestTamperedReportsRejected(t *testing.T) {
	r := newRig(t, vdaf.Spec{Kind: vdaf.Sum, Max: 100}, 2)
	for _, v := range []string{"5", "6"} {
		r.mustUpload(r.report(v, r.clk.now()))
	}
	// A client (or the leader) that changes the leader's share: it still
	// parses, but the proof no longer checks out with the helper's share.
	bad := r.report("50", r.clk.now())
	bad.Leader[len(bad.Leader)/2] ^= 1
	r.mustUpload(bad)
	// A changed sealed helper share doesn't open.
	bad2 := r.report("50", r.clk.now())
	bad2.Helper[len(bad2.Helper)-1] ^= 1
	r.mustUpload(bad2)
	// The helper share of one report moved onto another report: sealed to
	// the other report's id, so it doesn't open either.
	a, b := r.report("1", r.clk.now()), r.report("2", r.clk.now())
	a.Helper = b.Helper
	r.mustUpload(a)
	if err := r.L.Aggregate(r.ctx, nil); err != nil {
		t.Fatal(err)
	}
	acc, pend, rej := r.L.Counts()
	if acc != 2 || pend != 0 || rej != 3 {
		t.Fatalf("accepted %d pending %d rejected %d", acc, pend, rej)
	}
	r.clk.set(t0.Add(time.Hour + task.CollectGrace))
	res := r.open(r.collect(t0.Unix()), t0.Unix())
	if res.Reports != 2 || res.Values[0] != 11 {
		t.Fatalf("got %d reports, sum %v", res.Reports, res.Values)
	}
}

func TestUploadChecks(t *testing.T) {
	r := newRig(t, vdaf.Spec{Kind: vdaf.Count}, 2)
	rep := r.report("yes", r.clk.now())
	r.mustUpload(rep)
	resp := r.upload(rep)
	r.want(resp, "")
	if !resp.Repeat {
		t.Fatal("identical upload not marked as a repeat")
	}
	other := r.report("no", r.clk.now())
	other.ID = rep.ID
	r.want(r.upload(other), wire.CodeDuplicate)
	r.want(r.upload(r.report("yes", r.clk.now().Add(2*time.Hour))), wire.CodeWindow) // a future window
	odd := r.report("yes", r.clk.now())
	odd.Window += 60
	r.want(r.upload(odd), wire.CodeWindow) // not a window start
	short := r.report("yes", r.clk.now())
	short.Leader = short.Leader[:3]
	r.want(r.upload(short), wire.CodeMalformed)
	noid := r.report("yes", r.clk.now())
	noid.ID = noid.ID[:8]
	r.want(r.upload(noid), wire.CodeBadRequest)
	wrong := &wire.Request{V: 1, Task: task.NewID(), Type: wire.Upload, Req: "x", Report: r.report("yes", r.clk.now())}
	r.want(r.L.Handle(r.ctx, wrong), wire.CodeWrongTask)
}

func TestCollectChecks(t *testing.T) {
	r := newRig(t, vdaf.Spec{Kind: vdaf.Count}, 3)
	w0 := t0.Unix()
	r.mustUpload(r.report("yes", r.clk.now()))
	r.mustUpload(r.report("yes", r.clk.now()))
	r.want(r.collect(w0), wire.CodeOpen)
	r.clk.set(t0.Add(time.Hour + time.Minute)) // ended, but inside the grace time
	r.want(r.collect(w0), wire.CodeOpen)
	r.clk.set(t0.Add(time.Hour + task.CollectGrace))
	r.want(r.collect(w0), wire.CodeTooFew)
	// Signed by someone else.
	other, _ := task.NewCollectorKeys()
	n := bytes.Repeat([]byte{2}, 16)
	req := r.collectReq(w0, n)
	req.Collect.Sig = ed25519.Sign(ed25519.PrivateKey(other.SignPrivate), task.CollectMessage(r.tk.ID, w0, n))
	r.want(r.L.Handle(r.ctx, req), wire.CodeAuth)
	// A valid signature for another window doesn't carry over.
	req = r.collectReq(w0+3600, n)
	req.Collect.Window = w0
	r.want(r.L.Handle(r.ctx, req), wire.CodeAuth)
	// The helper refuses too when asked directly with a bad signature.
	sr := wire.ShareRequest{Collect: *req.Collect, Count: 2, Checksum: make([]byte, 32)}
	r.want(r.helperCall(wire.AggShare, wire.Encode(sr), r.L.auth), wire.CodeAuth)
}

// helperCall sends the helper one request MAC'd with key, as the leader
// would, and returns its answer.
func (r *rig) helperCall(kind string, body, key []byte) *wire.Response {
	id := rpc.NewReqID()
	return r.H.Handle(&wire.Request{V: 1, Task: r.tk.ID, Type: kind, Req: id, Body: body, MAC: task.MAC(key, "L>H", kind, id, body)})
}

func TestHelperOnlyTalksToTheLeader(t *testing.T) {
	r := newRig(t, vdaf.Spec{Kind: vdaf.Count}, 2)
	job := wire.Encode(wire.Job{ID: "j1"})
	r.want(r.helperCall(wire.Aggregate, job, []byte("not the key")), wire.CodeAuth)
	resp := r.helperCall(wire.Aggregate, job, r.L.auth)
	r.want(resp, "")
	// The leader's own MAC sent back as an "answer" fails: directions differ.
	if task.CheckMAC(r.L.auth, "H>L", wire.Aggregate, "id", job, task.MAC(r.L.auth, "L>H", wire.Aggregate, "id", job)) {
		t.Fatal("a reflected leader MAC passed as a helper answer")
	}
	// Upload sent straight to the helper.
	r.want(r.H.Handle(&wire.Request{V: 1, Task: r.tk.ID, Type: wire.Upload, Req: "x"}), wire.CodeBadRequest)
	// MAC over a different body.
	id := "abc"
	req := &wire.Request{V: 1, Task: r.tk.ID, Type: wire.Aggregate, Req: id, Body: job, MAC: task.MAC(r.L.auth, "L>H", wire.Aggregate, id, []byte("{}"))}
	r.want(r.H.Handle(req), wire.CodeAuth)
}

func TestLostAnswersAndRestarts(t *testing.T) {
	r := newRig(t, vdaf.Spec{Kind: vdaf.Count}, 2)
	for i := 0; i < 4; i++ {
		r.mustUpload(r.report("yes", r.clk.now()))
	}
	// The helper's answer to the first job is lost: the leader sends the
	// same job again and gets the helper's stored answer (no double count).
	r.net.LoseReplies(1)
	if err := r.L.Aggregate(r.ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, n := r.H.Counts(); n != 4 {
		t.Fatalf("helper counted %d", n)
	}
	// The helper checks a job but every answer is lost, and the leader
	// dies before it hears back. The job is on disk: the restarted leader
	// sends the same job (new request id) and the helper answers it from
	// its job cache, counting nothing twice.
	r.mustUpload(r.report("yes", r.clk.now()))
	r.mustUpload(r.report("no", r.clk.now()))
	r.L.JobSize = 1
	r.net.LoseReplies(3)
	if err := r.L.Aggregate(r.ctx, nil); err == nil {
		t.Fatal("aggregate with every answer lost succeeded")
	}
	if _, n := r.H.Counts(); n != 5 {
		t.Fatalf("helper counted %d, want 5", n)
	}
	r.openLeader() // restart: JobSize back to its default
	r.stopHelper() // and the helper restarts too
	r.startHelper()
	r.net.LoseTo(helperAddr, 1) // first send of the resumed job is lost as well
	if err := r.L.Aggregate(r.ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, n := r.H.Counts(); n != 6 {
		t.Fatalf("helper counted %d, want 6", n)
	}
	r.clk.set(t0.Add(time.Hour + task.CollectGrace))
	res := r.open(r.collect(t0.Unix()), t0.Unix())
	if res.Reports != 6 || res.Values[0] != 5 {
		t.Fatalf("got %d reports, %v yes", res.Reports, res.Values)
	}
	// Helper offline: collect says so and the window is not released.
	r.mustUpload(r.report("yes", t0.Add(time.Hour+time.Minute)))
	r.mustUpload(r.report("yes", t0.Add(time.Hour+time.Minute)))
	r.stopHelper()
	r.clk.set(t0.Add(2*time.Hour + task.CollectGrace))
	r.want(r.collect(t0.Unix()+3600), wire.CodeUnavailable)
	r.startHelper()
	res = r.open(r.collect(t0.Unix()+3600), t0.Unix()+3600)
	if res.Reports != 2 || res.Values[0] != 2 {
		t.Fatalf("second window: %d reports, %v", res.Reports, res.Values)
	}
}

func TestLostReleaseAnswerIsRepeatable(t *testing.T) {
	r := newRig(t, vdaf.Spec{Kind: vdaf.Count}, 2)
	r.mustUpload(r.report("yes", r.clk.now()))
	r.mustUpload(r.report("no", r.clk.now()))
	if err := r.L.Aggregate(r.ctx, nil); err != nil {
		t.Fatal(err)
	}
	r.clk.set(t0.Add(time.Hour + task.CollectGrace))
	// The helper releases its share, but every answer to the leader is
	// lost: the collect fails, and the leader has not released.
	r.net.LoseReplies(10)
	r.want(r.collect(t0.Unix()), wire.CodeUnavailable)
	r.net.LoseReplies(0)
	// The collector asks again with the same (derived) nonce: the helper
	// hands back its stored share and the leader completes.
	res := r.open(r.collect(t0.Unix()), t0.Unix())
	if res.Reports != 2 || res.Values[0] != 1 {
		t.Fatalf("got %d, %v", res.Reports, res.Values)
	}
}

func TestBatchMismatch(t *testing.T) {
	r := newRig(t, vdaf.Spec{Kind: vdaf.Count}, 2)
	r.mustUpload(r.report("yes", r.clk.now()))
	r.mustUpload(r.report("yes", r.clk.now()))
	if err := r.L.Aggregate(r.ctx, nil); err != nil {
		t.Fatal(err)
	}
	// A leader (or anyone with the verify key) slips the helper a report it
	// never counts itself. The helper's count and checksum no longer match
	// the leader's, and the collect is refused.
	extra := r.report("yes", r.clk.now())
	var nonce [16]byte
	copy(nonce[:], extra.ID)
	_, lps, err := r.v.PrepInit(&r.vk, &nonce, 0, extra.Public, extra.Leader)
	if err != nil {
		t.Fatal(err)
	}
	job := wire.Job{ID: "sneaky", Items: []wire.JobItem{{ID: extra.ID, Window: extra.Window, Public: extra.Public, Helper: extra.Helper, LeaderPS: lps}}}
	r.want(r.helperCall(wire.Aggregate, wire.Encode(job), r.L.auth), "")
	r.clk.set(t0.Add(time.Hour + task.CollectGrace))
	r.want(r.collect(t0.Unix()), wire.CodeMismatch)
}

func TestHelperRefusesReplays(t *testing.T) {
	r := newRig(t, vdaf.Spec{Kind: vdaf.Count}, 2)
	rep := r.report("yes", r.clk.now())
	var nonce [16]byte
	copy(nonce[:], rep.ID)
	_, lps, _ := r.v.PrepInit(&r.vk, &nonce, 0, rep.Public, rep.Leader)
	item := wire.JobItem{ID: rep.ID, Window: rep.Window, Public: rep.Public, Helper: rep.Helper, LeaderPS: lps}
	// Twice in one job, and again in a later job: counted once.
	resp := r.helperCall(wire.Aggregate, wire.Encode(wire.Job{ID: "a", Items: []wire.JobItem{item, item}}), r.L.auth)
	r.want(resp, "")
	var ans wire.JobAnswer
	if err := json.Unmarshal(resp.Body, &ans); err != nil {
		t.Fatal(err)
	}
	if ans.Items[0].Reject != "" || !strings.Contains(ans.Items[1].Reject, "twice") {
		t.Fatalf("answers %+v", ans.Items)
	}
	resp = r.helperCall(wire.Aggregate, wire.Encode(wire.Job{ID: "b", Items: []wire.JobItem{item}}), r.L.auth)
	json.Unmarshal(resp.Body, &ans)
	if !strings.Contains(ans.Items[0].Reject, "seen before") {
		t.Fatalf("replay answer %+v", ans.Items)
	}
	if _, n := r.H.Counts(); n != 1 {
		t.Fatalf("helper counted %d", n)
	}
}

func TestStateSurvivesRestart(t *testing.T) {
	r := newRig(t, vdaf.Spec{Kind: vdaf.Histogram, Buckets: []string{"a", "b"}}, 2)
	r.mustUpload(r.report("a", r.clk.now()))
	r.openLeader() // pending report kept on disk
	r.mustUpload(r.report("b", r.clk.now()))
	if err := r.L.Aggregate(r.ctx, nil); err != nil {
		t.Fatal(err)
	}
	r.openLeader()
	r.stopHelper()
	r.startHelper()
	r.clk.set(t0.Add(time.Hour + task.CollectGrace))
	res := r.open(r.collect(t0.Unix()), t0.Unix())
	if !eq(res.Values, []uint64{1, 1}) {
		t.Fatalf("got %v", res.Values)
	}
	// Leader state on disk holds no plaintext helper share and, once
	// aggregated, no client shares at all.
	b, _ := os.ReadFile(filepath.Join(r.ld, StateFile))
	var st leaderState
	if err := json.Unmarshal(b, &st); err != nil || len(st.Pending) != 0 || st.Job != nil {
		t.Fatalf("leader state: %v pending %d", err, len(st.Pending))
	}
	fi, _ := os.Stat(filepath.Join(r.ld, StateFile))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("state mode %v", fi.Mode())
	}
}

func TestStatus(t *testing.T) {
	r := newRig(t, vdaf.Spec{Kind: vdaf.Count}, 2)
	r.mustUpload(r.report("yes", r.clk.now()))
	bad := r.report("yes", r.clk.now())
	bad.Leader[len(bad.Leader)/2] ^= 1
	r.mustUpload(bad)
	if err := r.L.Aggregate(r.ctx, nil); err != nil {
		t.Fatal(err)
	}
	r.mustUpload(r.report("no", r.clk.now()))
	resp := r.L.Handle(r.ctx, &wire.Request{V: 1, Task: r.tk.ID, Type: wire.Status, Req: "s"})
	r.want(resp, "")
	ws := resp.Status.Windows
	if len(ws) != 1 || ws[0].Accepted != 1 || ws[0].Pending != 1 || ws[0].Rejected != 1 {
		t.Fatalf("status %+v", ws)
	}
}
