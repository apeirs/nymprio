package aggregator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/apeirs/nymprio/rpc"
	"github.com/apeirs/nymprio/task"
	"github.com/apeirs/nymprio/vdaf"
	"github.com/apeirs/nymprio/wire"
)

// Report states at the leader.
const (
	stPending  = "pending"
	stAccepted = "accepted"
	stRejected = "rejected"
)

type pending struct {
	Report wire.Report `json:"report"`
}

type seen struct {
	Window int64  `json:"window"`
	Digest []byte `json:"digest"` // SHA-256 of the upload, to tell a repeat from a reuse
	Status string `json:"status"`
}

type leaderState struct {
	Pending map[string]*pending `json:"pending"`
	Seen    map[string]*seen    `json:"seen"`
	Windows map[int64]*window   `json:"windows"`
	// Job is the batch in flight to the helper, written before it is sent:
	// after a crash the same job goes again and the helper answers it again.
	Job *wire.Job `json:"job,omitempty"`
	// Collections keeps each released window's answer for repeats.
	Collections map[int64]*wire.Collection `json:"collections,omitempty"`
}

// Leader takes client reports and runs the checks with the helper.
type Leader struct {
	*Dir
	V   vdaf.VDAF
	Log func(string)
	// JobSize caps reports per job; AggEvery is how often pending reports
	// go to the helper; Policy is how the leader calls the helper.
	JobSize  int
	AggEvery time.Duration
	Policy   rpc.Policy
	// Skew is how far in the future a report's window may start (client
	// clocks are not exact).
	Skew time.Duration

	auth  []byte
	now   func() time.Time
	mu    sync.Mutex // guards st
	jobMu sync.Mutex // one job or collection at a time
	st    leaderState
	mux   *rpc.Mux
}

// OpenLeader loads a leader directory.
func OpenLeader(path string) (*Leader, error) {
	d, err := OpenDir(path)
	if err != nil {
		return nil, err
	}
	if d.Config.Role != RoleLeader {
		return nil, fmt.Errorf("%s is a %s directory", path, d.Config.Role)
	}
	v, err := d.Task.VDAF()
	if err != nil {
		return nil, err
	}
	l := &Leader{Dir: d, V: v, Log: func(string) {}, JobSize: 100, AggEvery: 30 * time.Second,
		Policy: rpc.Policy{Surbs: 10, Attempt: 45 * time.Second, Attempts: 3}, Skew: 5 * time.Minute,
		auth: task.AuthKey(d.VK[:], d.Task.ID), now: time.Now}
	l.st = leaderState{Pending: map[string]*pending{}, Seen: map[string]*seen{}, Windows: map[int64]*window{},
		Collections: map[int64]*wire.Collection{}}
	if err := task.ReadJSON(filepath.Join(path, StateFile), &l.st); err != nil && !isNotExist(err) {
		return nil, err
	}
	if l.st.Pending == nil {
		l.st.Pending = map[string]*pending{}
	}
	if l.st.Seen == nil {
		l.st.Seen = map[string]*seen{}
	}
	if l.st.Windows == nil {
		l.st.Windows = map[int64]*window{}
	}
	if l.st.Collections == nil {
		l.st.Collections = map[int64]*wire.Collection{}
	}
	return l, nil
}

// SetClock replaces time.Now (tests).
func (l *Leader) SetClock(now func() time.Time) { l.now = now }

func (l *Leader) save() error { return saveJSON(filepath.Join(l.Path, StateFile), &l.st) }

// Counts returns accepted, pending and rejected reports over all windows.
func (l *Leader) Counts() (acc, pend, rej int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range l.st.Seen {
		switch s.Status {
		case stAccepted:
			acc++
		case stPending:
			pend++
		case stRejected:
			rej++
		}
	}
	for _, w := range l.st.Windows {
		if w.Released != nil { // seen entries of released windows are pruned
			acc += int(w.Count)
			rej += w.Rejected
		}
	}
	return
}

func digest(r *wire.Report) []byte {
	h := sha256.Sum256(wire.Encode(r))
	return h[:]
}

// handleUpload stores one report after checking everything the leader can
// check alone. The helper share stays sealed; the leader's share is kept
// only until the report is aggregated.
func (l *Leader) handleUpload(req *wire.Request) *wire.Response {
	r := req.Report
	if r == nil || len(r.ID) != 16 || len(r.Leader) == 0 || len(r.Helper) == 0 || len(r.Helper) > 64<<10 || len(r.Leader) > 1<<20 {
		return wire.Fail(req.Req, wire.CodeBadRequest, "incomplete report")
	}
	now := l.now()
	if !l.Task.ValidWindow(r.Window) {
		return wire.Fail(req.Req, wire.CodeWindow, "the report's window is not one of this task's")
	}
	if time.Unix(r.Window, 0).After(now.Add(l.Skew)) {
		return wire.Fail(req.Req, wire.CodeWindow, "the report's window has not started (check your clock)")
	}
	var nonce [16]byte
	copy(nonce[:], r.ID)
	if _, _, err := l.V.PrepInit(&l.VK, &nonce, 0, r.Public, r.Leader); err != nil {
		return wire.Fail(req.Req, wire.CodeMalformed, "the leader share does not parse: "+err.Error())
	}
	d := digest(r)
	key := idHex(r.ID)
	l.mu.Lock()
	defer l.mu.Unlock()
	if w := l.st.Windows[r.Window]; w != nil && w.Released != nil {
		return wire.Fail(req.Req, wire.CodeWindow, "this window's total was already released; the report came too late")
	}
	if s := l.st.Seen[key]; s != nil {
		if bytes.Equal(s.Digest, d) {
			resp := wire.OKResp(req.Req)
			resp.Repeat = true
			l.Log("repeated upload answered again")
			return resp
		}
		return wire.Fail(req.Req, wire.CodeDuplicate, "report id already used by another report")
	}
	l.st.Pending[key] = &pending{Report: *r}
	l.st.Seen[key] = &seen{Window: r.Window, Digest: d, Status: stPending}
	if l.st.Windows[r.Window] == nil {
		l.st.Windows[r.Window] = &window{}
	}
	if err := l.save(); err != nil {
		delete(l.st.Pending, key)
		delete(l.st.Seen, key)
		return wire.Fail(req.Req, wire.CodeBusy, "could not store the report")
	}
	l.Log(fmt.Sprintf("report stored for window %s (%d pending)", fmtWindow(r.Window), len(l.st.Pending)))
	return wire.OKResp(req.Req)
}

func fmtWindow(w int64) string { return time.Unix(w, 0).UTC().Format("2006-01-02T15:04Z") }

func (l *Leader) status(req *wire.Request) *wire.Response {
	l.mu.Lock()
	defer l.mu.Unlock()
	per := map[int64]*wire.WindowStatus{}
	get := func(w int64) *wire.WindowStatus {
		if per[w] == nil {
			per[w] = &wire.WindowStatus{Start: w}
		}
		return per[w]
	}
	for _, s := range l.st.Seen {
		ws := get(s.Window)
		switch s.Status {
		case stAccepted:
			ws.Accepted++
		case stPending:
			ws.Pending++
		case stRejected:
			ws.Rejected++
		}
	}
	for w, win := range l.st.Windows {
		if win.Released != nil {
			ws := get(w)
			ws.Collected, ws.Accepted, ws.Rejected = true, int(win.Count), win.Rejected
		}
	}
	info := &wire.StatusInfo{Now: l.now().Unix()}
	for _, ws := range per {
		info.Windows = append(info.Windows, *ws)
	}
	sort.Slice(info.Windows, func(i, j int) bool { return info.Windows[i].Start < info.Windows[j].Start })
	resp := wire.OKResp(req.Req)
	resp.Status = info
	return resp
}

// nextJob returns the job in flight, or makes one from pending reports
// (those of window only, if only is set). Reports of released windows are
// dropped here: they arrived after their total went out.
func (l *Leader) nextJob(only *int64) (*wire.Job, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.st.Job != nil {
		return l.st.Job, nil
	}
	keys := make([]string, 0, len(l.st.Pending))
	for k, p := range l.st.Pending {
		if w := l.st.Windows[p.Report.Window]; w != nil && w.Released != nil {
			delete(l.st.Pending, k)
			delete(l.st.Seen, k)
			w.Rejected++
			continue
		}
		if only == nil || p.Report.Window == *only {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil, nil
	}
	sort.Strings(keys)
	if len(keys) > l.JobSize {
		keys = keys[:l.JobSize]
	}
	job := &wire.Job{ID: rpc.NewReqID()}
	for _, k := range keys {
		r := l.st.Pending[k].Report
		var nonce [16]byte
		copy(nonce[:], r.ID)
		_, lps, err := l.V.PrepInit(&l.VK, &nonce, 0, r.Public, r.Leader)
		if err != nil { // checked at upload; only a changed task gets here
			delete(l.st.Pending, k)
			l.st.Seen[k].Status = stRejected
			l.st.Windows[r.Window].Rejected++
			continue
		}
		job.Items = append(job.Items, wire.JobItem{ID: r.ID, Window: r.Window, Public: r.Public, Helper: r.Helper, LeaderPS: lps})
	}
	if len(job.Items) == 0 {
		return nil, l.save()
	}
	l.st.Job = job
	if err := l.save(); err != nil {
		l.st.Job = nil
		return nil, err
	}
	return job, nil
}

// authCall sends a MAC'd request to the helper and checks the answer's MAC.
func (l *Leader) authCall(ctx context.Context, kind string, body []byte) ([]byte, error) {
	if l.mux == nil {
		return nil, errors.New("leader is not connected to the mixnet")
	}
	id := rpc.NewReqID()
	req := &wire.Request{V: wire.Version, Task: l.Task.ID, Type: kind, Req: id, Body: body,
		MAC: task.MAC(l.auth, "L>H", kind, id, body)}
	p := l.Policy
	p.OnRetry = func(try int) {
		l.Log(fmt.Sprintf("no answer from the helper yet, sending the same %s again (try %d)", kind, try))
	}
	resp, err := l.mux.Call(ctx, l.Task.Helper, req, p)
	if err != nil {
		return nil, err
	}
	if !task.CheckMAC(l.auth, "H>L", kind, id, resp.Body, resp.MAC) {
		return nil, errors.New("helper answer failed authentication")
	}
	return resp.Body, nil
}

// runJob sends one job to the helper and applies the answer. It returns
// how many reports it settled.
func (l *Leader) runJob(ctx context.Context, only *int64) (int, error) {
	job, err := l.nextJob(only)
	if err != nil || job == nil {
		return 0, err
	}
	body, err := l.authCall(ctx, wire.Aggregate, wire.Encode(job))
	if err != nil {
		return 0, err
	}
	var ans wire.JobAnswer
	if err := json.Unmarshal(body, &ans); err != nil || ans.Job != job.ID || len(ans.Items) != len(job.Items) {
		return 0, errors.New("helper answered a different job")
	}
	for i := range ans.Items {
		if !bytes.Equal(ans.Items[i].ID, job.Items[i].ID) {
			return 0, errors.New("helper answer does not match the job's reports")
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	acc, rej := 0, 0
	for i, it := range job.Items {
		key := idHex(it.ID)
		p := l.st.Pending[key]
		w := l.st.Windows[it.Window]
		res := ans.Items[i]
		ok := false
		if p != nil && res.Reject == "" && w.Released == nil {
			ok = l.prepare(p, it.LeaderPS, res.HelperPS, w, it.ID)
		}
		delete(l.st.Pending, key)
		if w.Released != nil {
			// Released windows keep their counts on the window, not in
			// Seen (pruned at release); keeping the entry would count
			// this rejection twice.
			delete(l.st.Seen, key)
		} else if s := l.st.Seen[key]; s != nil {
			if ok {
				s.Status = stAccepted
			} else {
				s.Status = stRejected
			}
		}
		if ok {
			acc++
		} else {
			w.Rejected++
			rej++
			why := res.Reject
			if why == "" {
				why = "failed the proof check at the leader"
			}
			l.Log(fmt.Sprintf("report rejected: %s", why))
		}
	}
	l.st.Job = nil
	if err := l.save(); err != nil {
		return 0, err
	}
	l.Log(fmt.Sprintf("job %s: helper checked %s, %d valid, %d rejected", short(job.ID), Plural(len(job.Items), "report"), acc, rej))
	return len(job.Items), nil
}

// prepare finishes one report at the leader: both prep shares must decide
// to valid, then the leader's output share is added to the window.
func (l *Leader) prepare(p *pending, lps, hps []byte, w *window, id []byte) bool {
	r := p.Report
	var nonce [16]byte
	copy(nonce[:], r.ID)
	st, lps2, err := l.V.PrepInit(&l.VK, &nonce, 0, r.Public, r.Leader)
	if err != nil || !bytes.Equal(lps, lps2) {
		return false
	}
	msg, err := l.V.Decide(lps, hps)
	if err != nil {
		return false
	}
	out, err := l.V.Next(st, msg)
	if err != nil {
		return false
	}
	return w.add(l.V, out, id) == nil
}

// Aggregate runs jobs until nothing is pending (or one fails).
func (l *Leader) Aggregate(ctx context.Context, only *int64) error {
	l.jobMu.Lock()
	defer l.jobMu.Unlock()
	return l.aggregate(ctx, only)
}

func (l *Leader) aggregate(ctx context.Context, only *int64) error {
	for {
		n, err := l.runJob(ctx, only)
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
	}
}

// handleCollect releases one window: the collector's signature must check,
// the window must be over, every report of it must have been through the
// helper, both aggregators must agree on which reports are in it, and there
// must be at least min_batch of them. A window is released once.
func (l *Leader) handleCollect(ctx context.Context, req *wire.Request) *wire.Response {
	c := req.Collect
	if c == nil || len(c.Nonce) != 16 {
		return wire.Fail(req.Req, wire.CodeBadRequest, "incomplete collect request")
	}
	if !ed25519.Verify(l.Task.CollectorSign, task.CollectMessage(l.Task.ID, c.Window, c.Nonce), c.Sig) {
		return wire.Fail(req.Req, wire.CodeAuth, "collect request not signed by the task's collector")
	}
	if !l.Task.ValidWindow(c.Window) {
		return wire.Fail(req.Req, wire.CodeWindow, "not one of this task's windows")
	}
	if ready := l.Task.WindowEnd(c.Window).Add(task.CollectGrace); l.now().Before(ready) {
		return wire.Fail(req.Req, wire.CodeOpen, "this window can be collected from "+ready.UTC().Format(time.RFC3339))
	}
	l.jobMu.Lock()
	defer l.jobMu.Unlock()
	answer := func(col *wire.Collection) *wire.Response {
		resp := wire.OKResp(req.Req)
		resp.Collection = col
		return resp
	}
	l.mu.Lock()
	w := l.st.Windows[c.Window]
	if w != nil && w.Released != nil {
		col := l.st.Collections[c.Window]
		same := bytes.Equal(w.CollectNonce, c.Nonce)
		l.mu.Unlock()
		if same && col != nil {
			l.Log("repeated collect request answered again")
			return answer(col)
		}
		return wire.Fail(req.Req, wire.CodeCollected, "this window's total was already released")
	}
	l.mu.Unlock()
	only := c.Window
	if err := l.aggregate(ctx, &only); err != nil {
		l.Log("collect: helper unreachable: " + err.Error())
		return wire.Fail(req.Req, wire.CodeUnavailable, "could not finish checking the window with the helper: "+err.Error())
	}
	l.mu.Lock()
	w = l.st.Windows[c.Window]
	if w == nil || w.Count < uint64(l.Task.MinBatch) {
		var n uint64
		if w != nil {
			n = w.Count
		}
		l.mu.Unlock()
		return wire.Fail(req.Req, wire.CodeTooFew, fmt.Sprintf("only %d valid reports in this window, the task needs %d", n, l.Task.MinBatch))
	}
	sr := wire.ShareRequest{Collect: *c, Count: w.Count, Checksum: w.checksum()}
	l.mu.Unlock()
	body, err := l.authCall(ctx, wire.AggShare, wire.Encode(sr))
	if err != nil {
		var re *rpc.RemoteError
		if errors.As(err, &re) {
			l.Log("collect: helper refused: " + re.Error())
			return wire.Fail(req.Req, re.Code, "helper: "+re.Msg)
		}
		return wire.Fail(req.Req, wire.CodeUnavailable, "helper: "+err.Error())
	}
	var hs wire.SealedShare
	if err := json.Unmarshal(body, &hs); err != nil || hs.Window != c.Window {
		return wire.Fail(req.Req, wire.CodeUnavailable, "helper sent a malformed share")
	}
	if hs.Count != sr.Count || !bytes.Equal(hs.Checksum, sr.Checksum) {
		return wire.Fail(req.Req, wire.CodeMismatch, "the aggregators disagree about the batch")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	ls, err := w.seal(l.Task, l.V, c.Window, RoleLeader)
	if err != nil {
		return wire.Fail(req.Req, wire.CodeBusy, err.Error())
	}
	col := &wire.Collection{Window: c.Window, Leader: *ls, Helper: hs}
	w.Released, w.CollectNonce = ls, c.Nonce
	w.Share = nil // the share is only needed until it is sealed
	l.st.Collections[c.Window] = col
	for k, s := range l.st.Seen {
		if s.Window == c.Window {
			delete(l.st.Seen, k)
		}
	}
	if err := l.save(); err != nil {
		return wire.Fail(req.Req, wire.CodeBusy, "could not record the release")
	}
	l.Log(fmt.Sprintf("window %s released to the collector: %d reports", fmtWindow(c.Window), w.Count))
	return answer(col)
}

// Handle answers one request.
func (l *Leader) Handle(ctx context.Context, req *wire.Request) *wire.Response {
	if req.Task != l.Task.ID {
		return wire.Fail(req.Req, wire.CodeWrongTask, "this leader runs another task")
	}
	switch req.Type {
	case wire.Upload:
		return l.handleUpload(req)
	case wire.Status:
		return l.status(req)
	case wire.Collect:
		return l.handleCollect(ctx, req)
	}
	return wire.Fail(req.Req, wire.CodeBadRequest, "unknown request type "+req.Type)
}

// Serve answers requests on mux and sends pending reports to the helper
// every AggEvery, until ctx ends (nil) or the Nym client fails (error).
func (l *Leader) Serve(ctx context.Context, mux *rpc.Mux) error {
	l.mux = mux
	sctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	// Stop the aggregation loop before waiting for it: when the Nym client
	// dies, ctx is still live, and waiting first would hang serve forever
	// instead of restarting the client.
	defer func() { cancel(); wg.Wait() }()
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(l.AggEvery)
		defer t.Stop()
		for {
			select {
			case <-sctx.Done():
				return
			case <-t.C:
				if err := l.Aggregate(sctx, nil); err != nil && sctx.Err() == nil {
					l.Log("aggregation postponed: " + err.Error())
				}
			}
		}
	}()
	sem := make(chan struct{}, 16)
	for in := range mux.Requests {
		if in.Req.Type == wire.Aggregate || in.Req.Type == wire.AggShare {
			continue // helper requests: not ours
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(in rpc.Incoming) {
			defer func() { <-sem; wg.Done() }()
			resp := l.Handle(sctx, in.Req)
			if !resp.OK {
				l.Log(fmt.Sprintf("refused %s: %s", in.Req.Type, resp.Code))
			}
			if err := mux.Reply(sctx, in, resp); err != nil && sctx.Err() == nil {
				l.Log("reply failed: " + err.Error())
			}
		}(in)
	}
	if ctx.Err() != nil {
		return nil
	}
	return mux.Err()
}
