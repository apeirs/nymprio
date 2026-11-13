package aggregator

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/apeirs/nymprio/client"
	"github.com/apeirs/nymprio/rpc"
	"github.com/apeirs/nymprio/task"
	"github.com/apeirs/nymprio/vdaf"
	"github.com/apeirs/nymprio/wire"
)

// The tests in this file check that each party enforces its rules on its
// own, against a peer that breaks them. The other tests mostly run honest
// parties, where one side's check hides a missing check on the other.

// item turns a report into the job item the leader would send.
func (r *rig) item(rep *wire.Report) wire.JobItem {
	r.t.Helper()
	var nonce [16]byte
	copy(nonce[:], rep.ID)
	_, lps, err := r.v.PrepInit(&r.vk, &nonce, 0, rep.Public, rep.Leader)
	if err != nil {
		r.t.Fatal(err)
	}
	return wire.JobItem{ID: rep.ID, Window: rep.Window, Public: rep.Public, Helper: rep.Helper, LeaderPS: lps}
}

// signedShareReq is a collect request signed by the real collector, as a
// leader would forward it to the helper.
func (r *rig) signedShareReq(w int64, nonce []byte, count uint64, sum []byte) []byte {
	req := r.collectReq(w, nonce)
	return wire.Encode(wire.ShareRequest{Collect: *req.Collect, Count: count, Checksum: sum})
}

func (r *rig) leaderSum(w int64) (uint64, []byte) {
	r.L.mu.Lock()
	defer r.L.mu.Unlock()
	win := r.L.st.Windows[w]
	return win.Count, win.checksum()
}

// A leader that breaks the rules gets nothing from the helper.
func TestHelperDistrustsTheLeader(t *testing.T) {
	r := newRig(t, vdaf.Spec{Kind: vdaf.Count}, 2)
	w0 := t0.Unix()
	r.mustUpload(r.report("yes", r.clk.now()))
	if err := r.L.Aggregate(r.ctx, nil); err != nil {
		t.Fatal(err)
	}
	n, sum := r.leaderSum(w0)
	nonce := bytes.Repeat([]byte{5}, 16)
	// Asks for a share while the window is still open.
	r.want(r.helperCall(wire.AggShare, r.signedShareReq(w0, nonce, n, sum), r.L.auth), wire.CodeOpen)
	// Asks for a share of a batch under the minimum.
	r.clk.set(t0.Add(time.Hour + task.CollectGrace))
	r.want(r.helperCall(wire.AggShare, r.signedShareReq(w0, nonce, n, sum), r.L.auth), wire.CodeTooFew)

	// Second window: two reports, then the leader claims the right count
	// over other report ids.
	w1 := w0 + 3600
	r.mustUpload(r.report("yes", r.clk.now()))
	r.mustUpload(r.report("no", r.clk.now()))
	if err := r.L.Aggregate(r.ctx, nil); err != nil {
		t.Fatal(err)
	}
	r.clk.set(t0.Add(2*time.Hour + task.CollectGrace))
	n, sum = r.leaderSum(w1)
	bad := bytes.Clone(sum)
	bad[0] ^= 1
	r.want(r.helperCall(wire.AggShare, r.signedShareReq(w1, nonce, n, bad), r.L.auth), wire.CodeMismatch)
	// The real collect goes through; after it, a second release of the
	// window with another (validly signed) nonce is refused.
	r.open(r.collect(w1), w1)
	r.want(r.helperCall(wire.AggShare, r.signedShareReq(w1, nonce, n, sum), r.L.auth), wire.CodeCollected)
	// A report for the released window is refused, not added to a total
	// that is already out.
	late := r.report("yes", t0.Add(time.Hour+time.Minute))
	resp := r.helperCall(wire.Aggregate, wire.Encode(wire.Job{ID: "late", Items: []wire.JobItem{r.item(late)}}), r.L.auth)
	r.want(resp, "")
	var ans wire.JobAnswer
	if err := json.Unmarshal(resp.Body, &ans); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ans.Items[0].Reject, "released") {
		t.Fatalf("late report answer: %+v", ans.Items[0])
	}
}

// The leader refuses to release a small batch itself, even when the helper
// would go along.
func TestLeaderEnforcesMinBatchItself(t *testing.T) {
	r := newRig(t, vdaf.Spec{Kind: vdaf.Count}, 2)
	r.mustUpload(r.report("yes", r.clk.now()))
	if err := r.L.Aggregate(r.ctx, nil); err != nil {
		t.Fatal(err)
	}
	// The helper holds a second report the leader never counted.
	extra := r.report("yes", r.clk.now())
	r.want(r.helperCall(wire.Aggregate, wire.Encode(wire.Job{ID: "x", Items: []wire.JobItem{r.item(extra)}}), r.L.auth), "")
	r.clk.set(t0.Add(time.Hour + task.CollectGrace))
	before := r.net.Hops()
	r.want(r.collect(t0.Unix()), wire.CodeTooFew)
	if len(r.net.Hops()) != len(before) {
		t.Fatal("the leader asked the helper to release a batch under the minimum")
	}
}

// fakeHelper replaces the helper with one the test scripts: it answers each
// request with answer(req), MAC'd with key.
func (r *rig) fakeHelper(key []byte, answer func(*wire.Request) []byte) {
	r.t.Helper()
	r.stopHelper()
	ctx, cancel := context.WithCancel(r.ctx)
	r.t.Cleanup(cancel)
	conn := r.net.NewClientAt(helperAddr)
	mux := rpc.New(ctx, conn, true, nil)
	go func() {
		for in := range mux.Requests {
			body := answer(in.Req)
			resp := wire.OKResp(in.Req.Req)
			resp.Body, resp.MAC = body, task.MAC(key, "H>L", in.Req.Type, in.Req.Req, body)
			_ = mux.Reply(ctx, in, resp)
		}
	}()
}

// helperPS computes the helper's real prep share for a job item, so the
// fake helper's answers pass the leader's proof check.
func (r *rig) helperPS(it wire.JobItem) []byte {
	share, err := task.Open(r.H.Config.HPKEPrivate, task.InfoHelperShare, task.ReportAAD(r.tk.ID, it.ID, it.Window, it.Public), it.Helper)
	if err != nil {
		r.t.Fatal(err)
	}
	var nonce [16]byte
	copy(nonce[:], it.ID)
	_, hps, err := r.v.PrepInit(&r.vk, &nonce, 1, it.Public, share)
	if err != nil {
		r.t.Fatal(err)
	}
	return hps
}

// allValid answers every job item as valid, with real prep shares.
func (r *rig) allValid(req *wire.Request) []byte {
	var job wire.Job
	if err := json.Unmarshal(req.Body, &job); err != nil {
		return nil
	}
	ans := wire.JobAnswer{Job: job.ID}
	for _, it := range job.Items {
		ans.Items = append(ans.Items, wire.JobResult{ID: it.ID, HelperPS: r.helperPS(it)})
	}
	return wire.Encode(ans)
}

// Answers that don't carry the helper's MAC settle nothing.
func TestLeaderRefusesUnauthenticatedAnswers(t *testing.T) {
	r := newRig(t, vdaf.Spec{Kind: vdaf.Count}, 2)
	r.mustUpload(r.report("yes", r.clk.now()))
	r.mustUpload(r.report("no", r.clk.now()))
	r.fakeHelper([]byte("someone who knows the helper's address, not the key"), r.allValid)
	if err := r.L.Aggregate(r.ctx, nil); err == nil || !strings.Contains(err.Error(), "authentication") {
		t.Fatalf("aggregate: %v", err)
	}
	if acc, pend, rej := r.L.Counts(); acc != 0 || pend != 2 || rej != 0 {
		t.Fatalf("counts %d valid, %d pending, %d rejected", acc, pend, rej)
	}
}

// A helper that says "valid" for a report in a window that was already
// released doesn't get the leader to add it to that window.
func TestLeaderKeepsReleasedWindowsClosed(t *testing.T) {
	r := newRig(t, vdaf.Spec{Kind: vdaf.Count}, 2)
	w0 := t0.Unix()
	r.mustUpload(r.report("yes", r.clk.now()))
	r.mustUpload(r.report("yes", r.clk.now()))
	if err := r.L.Aggregate(r.ctx, nil); err != nil {
		t.Fatal(err)
	}
	r.clk.set(t0.Add(time.Hour + task.CollectGrace))
	r.open(r.collect(w0), w0)
	// A job for that window already on disk when the window was released
	// (a state file restored from a backup, or written by an older version):
	// the leader resends a stored job as it is, without filtering it.
	late := r.report("yes", t0.Add(time.Minute))
	r.L.mu.Lock()
	key := idHex(late.ID)
	r.L.st.Pending[key] = &pending{Report: *late}
	r.L.st.Seen[key] = &seen{Window: w0, Digest: digest(late), Status: stPending}
	r.L.st.Job = &wire.Job{ID: "stored", Items: []wire.JobItem{r.item(late)}}
	r.L.mu.Unlock()
	r.fakeHelper(r.L.auth, r.allValid)
	if err := r.L.Aggregate(r.ctx, nil); err != nil {
		t.Fatal(err)
	}
	if n, _ := r.leaderSum(w0); n != 2 {
		t.Fatalf("released window now counts %d reports", n)
	}
	if _, _, rej := r.L.Counts(); rej != 1 {
		t.Fatalf("%d rejected, want the late report", rej)
	}
}

// A helper whose share covers another batch is caught by the leader before
// the leader releases its own share.
func TestLeaderComparesTheHelpersBatch(t *testing.T) {
	r := newRig(t, vdaf.Spec{Kind: vdaf.Count}, 2)
	w0 := t0.Unix()
	r.mustUpload(r.report("yes", r.clk.now()))
	r.mustUpload(r.report("yes", r.clk.now()))
	if err := r.L.Aggregate(r.ctx, nil); err != nil {
		t.Fatal(err)
	}
	r.clk.set(t0.Add(time.Hour + task.CollectGrace))
	n, sum := r.leaderSum(w0)
	r.fakeHelper(r.L.auth, func(req *wire.Request) []byte {
		other := bytes.Clone(sum)
		other[3] ^= 0x40
		ss := wire.SealedShare{Window: w0, Count: n, Checksum: other, Sealed: []byte("x")}
		return wire.Encode(ss)
	})
	r.want(r.collect(w0), wire.CodeMismatch)
	r.L.mu.Lock()
	released := r.L.st.Windows[w0].Released != nil
	r.L.mu.Unlock()
	if released {
		t.Fatal("the leader released its share")
	}
}

// The collector checks a collection itself: both shares over the same
// batch, and the batch at least the task's minimum.
func TestCollectorChecksTheCollection(t *testing.T) {
	r := newRig(t, vdaf.Spec{Kind: vdaf.Count}, 2)
	w0 := t0.Unix()
	r.mustUpload(r.report("yes", r.clk.now()))
	r.mustUpload(r.report("yes", r.clk.now()))
	if err := r.L.Aggregate(r.ctx, nil); err != nil {
		t.Fatal(err)
	}
	r.clk.set(t0.Add(time.Hour + task.CollectGrace))
	resp := r.collect(w0)
	col := resp.Collection
	if res := r.open(resp, w0); res.Reports != 2 {
		t.Fatalf("%d reports", res.Reports)
	}
	// Aggregators that each sealed a share over a different batch: each
	// share opens, but they must not be added.
	h := col.Helper
	h.Count, h.Checksum = 3, bytes.Repeat([]byte{9}, 32)
	sealed, err := task.Seal(r.tk.CollectorKey, task.InfoAggShare, task.AggAAD(r.tk.ID, w0, "helper", h.Count, h.Checksum), make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	h.Sealed = sealed
	mixed := *col
	mixed.Helper = h
	if _, err := client.Open(r.tk, r.v, r.keys, w0, &mixed); err == nil || !strings.Contains(err.Error(), "different reports") {
		t.Fatalf("mixed batches: %v", err)
	}
	// The same collection under a task that needs more reports.
	strict := *r.tk
	strict.MinBatch = 3
	if _, err := client.Open(&strict, r.v, r.keys, w0, col); err == nil || !strings.Contains(err.Error(), "minimum") {
		t.Fatalf("small batch: %v", err)
	}
	if _, err := client.Open(r.tk, r.v, r.keys, w0+3600, col); err == nil {
		t.Fatal("collection opened for another window")
	}
}

// Each aggregator runs the proof check itself: a report whose shares don't
// prove a valid value is refused by the helper, and by the leader even when
// the helper says it is fine.
func TestEachSideChecksTheProof(t *testing.T) {
	r := newRig(t, vdaf.Spec{Kind: vdaf.Sum, Max: 100}, 2)
	bad := r.report("50", r.clk.now())
	bad.Leader[len(bad.Leader)/2] ^= 1
	resp := r.helperCall(wire.Aggregate, wire.Encode(wire.Job{ID: "p", Items: []wire.JobItem{r.item(bad)}}), r.L.auth)
	r.want(resp, "")
	var ans wire.JobAnswer
	if err := json.Unmarshal(resp.Body, &ans); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ans.Items[0].Reject, "proof check failed") {
		t.Fatalf("helper answer: %+v", ans.Items[0])
	}
	bad2 := r.report("50", r.clk.now())
	bad2.Leader[len(bad2.Leader)/2] ^= 1
	r.mustUpload(bad2)
	r.fakeHelper(r.L.auth, r.allValid)
	if err := r.L.Aggregate(r.ctx, nil); err != nil {
		t.Fatal(err)
	}
	if acc, _, rej := r.L.Counts(); acc != 0 || rej != 1 {
		t.Fatalf("leader: %d valid, %d rejected", acc, rej)
	}
}
