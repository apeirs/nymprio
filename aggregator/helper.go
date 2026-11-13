package aggregator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"github.com/apeirs/nymprio/rpc"
	"github.com/apeirs/nymprio/task"
	"github.com/apeirs/nymprio/vdaf"
	"github.com/apeirs/nymprio/wire"
)

// keepJobs is how many answered jobs the helper remembers, so a job the
// leader sends again (a lost answer, a leader restart) gets the same answer
// instead of being counted twice.
const keepJobs = 256

type helperState struct {
	Seen    map[string]int64  `json:"seen"` // report id -> window, until the window is released
	Windows map[int64]*window `json:"windows"`
	Jobs    []*wire.JobAnswer `json:"jobs,omitempty"`
}

// Helper checks reports together with the leader. It never hears from
// clients: their shares reach it sealed, through the leader.
type Helper struct {
	*Dir
	V   vdaf.VDAF
	Log func(string)

	auth []byte
	now  func() time.Time
	mu   sync.Mutex
	st   helperState
}

// OpenHelper loads a helper directory.
func OpenHelper(path string) (*Helper, error) {
	d, err := OpenDir(path)
	if err != nil {
		return nil, err
	}
	if d.Config.Role != RoleHelper {
		return nil, fmt.Errorf("%s is a %s directory", path, d.Config.Role)
	}
	if len(d.Config.HPKEPrivate) == 0 {
		return nil, fmt.Errorf("%s has no helper key", path)
	}
	v, err := d.Task.VDAF()
	if err != nil {
		return nil, err
	}
	h := &Helper{Dir: d, V: v, Log: func(string) {}, auth: task.AuthKey(d.VK[:], d.Task.ID), now: time.Now}
	if err := task.ReadJSON(filepath.Join(path, StateFile), &h.st); err != nil && !isNotExist(err) {
		return nil, err
	}
	if h.st.Seen == nil {
		h.st.Seen = map[string]int64{}
	}
	if h.st.Windows == nil {
		h.st.Windows = map[int64]*window{}
	}
	return h, nil
}

// SetClock replaces time.Now (tests).
func (h *Helper) SetClock(now func() time.Time) { h.now = now }

func (h *Helper) save() error { return saveJSON(filepath.Join(h.Path, StateFile), &h.st) }

// check runs the helper's half of one report and, if both halves decide
// valid, adds its output share. It returns the helper's prep share or why
// the report is rejected.
func (h *Helper) check(it *wire.JobItem) ([]byte, string) {
	if len(it.ID) != 16 || !h.Task.ValidWindow(it.Window) {
		return nil, "bad report id or window"
	}
	w := h.st.Windows[it.Window]
	if w != nil && w.Released != nil {
		return nil, "window already released"
	}
	key := idHex(it.ID)
	if _, dup := h.st.Seen[key]; dup {
		return nil, "report id seen before"
	}
	share, err := task.Open(h.Config.HPKEPrivate, task.InfoHelperShare,
		task.ReportAAD(h.Task.ID, it.ID, it.Window, it.Public), it.Helper)
	if err != nil {
		return nil, "helper share does not open (tampered, or sealed to another key or report)"
	}
	var nonce [16]byte
	copy(nonce[:], it.ID)
	st, hps, err := h.V.PrepInit(&h.VK, &nonce, 1, it.Public, share)
	if err != nil {
		return nil, "helper share does not parse"
	}
	// The id is spent from here on, valid or not: a second report with the
	// same id must not get a second try.
	h.st.Seen[key] = it.Window
	msg, err := h.V.Decide(it.LeaderPS, hps)
	if err != nil {
		return nil, "proof check failed: the measurement is out of range or the shares were changed"
	}
	out, err := h.V.Next(st, msg)
	if err != nil {
		return nil, "proof check failed"
	}
	if w == nil {
		w = &window{}
		h.st.Windows[it.Window] = w
	}
	if err := w.add(h.V, out, it.ID); err != nil {
		return nil, "could not add the report"
	}
	return hps, ""
}

func (h *Helper) aggregate(body []byte) (*wire.JobAnswer, string, string) {
	var job wire.Job
	if err := json.Unmarshal(body, &job); err != nil || job.ID == "" {
		return nil, wire.CodeBadRequest, "malformed job"
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, a := range h.st.Jobs {
		if a.Job == job.ID {
			h.Log(fmt.Sprintf("job %s sent again; same answer", short(job.ID)))
			return a, "", ""
		}
	}
	ans := &wire.JobAnswer{Job: job.ID}
	acc := 0
	inJob := map[string]bool{}
	for i := range job.Items {
		it := &job.Items[i]
		var hps []byte
		why := "report id twice in one job"
		if !inJob[idHex(it.ID)] {
			inJob[idHex(it.ID)] = true
			hps, why = h.check(it)
		}
		if why == "" {
			acc++
		}
		ans.Items = append(ans.Items, wire.JobResult{ID: it.ID, HelperPS: hps, Reject: why})
	}
	h.st.Jobs = append(h.st.Jobs, ans)
	if len(h.st.Jobs) > keepJobs {
		h.st.Jobs = h.st.Jobs[len(h.st.Jobs)-keepJobs:]
	}
	if err := h.save(); err != nil {
		// Nothing was stored: reload what is on disk so the next try starts
		// from the same place.
		h.st = helperState{Seen: map[string]int64{}, Windows: map[int64]*window{}}
		_ = task.ReadJSON(filepath.Join(h.Path, StateFile), &h.st)
		if h.st.Seen == nil {
			h.st.Seen = map[string]int64{}
		}
		if h.st.Windows == nil {
			h.st.Windows = map[int64]*window{}
		}
		return nil, wire.CodeBusy, "could not store the job"
	}
	h.Log(fmt.Sprintf("job %s: checked %s, %d valid", short(job.ID), Plural(len(job.Items), "report"), acc))
	return ans, "", ""
}

func short(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}

// aggShare seals the helper's total for one window, after its own checks:
// the collector signed the request, the window is over, the leader counts
// the same reports, and there are enough of them.
func (h *Helper) aggShare(body []byte) (*wire.SealedShare, string, string) {
	var sr wire.ShareRequest
	if err := json.Unmarshal(body, &sr); err != nil {
		return nil, wire.CodeBadRequest, "malformed share request"
	}
	c := sr.Collect
	if !ed25519.Verify(h.Task.CollectorSign, task.CollectMessage(h.Task.ID, c.Window, c.Nonce), c.Sig) {
		return nil, wire.CodeAuth, "collect request not signed by the task's collector"
	}
	if !h.Task.ValidWindow(c.Window) {
		return nil, wire.CodeWindow, "not one of this task's windows"
	}
	if h.now().Before(h.Task.WindowEnd(c.Window)) {
		return nil, wire.CodeOpen, "this window is still open"
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	w := h.st.Windows[c.Window]
	if w != nil && w.Released != nil {
		if bytes.Equal(w.CollectNonce, c.Nonce) {
			return w.Released, "", ""
		}
		return nil, wire.CodeCollected, "this window's total was already released"
	}
	if w == nil || w.Count < uint64(h.Task.MinBatch) {
		return nil, wire.CodeTooFew, fmt.Sprintf("the helper holds fewer than %d valid reports for this window", h.Task.MinBatch)
	}
	if w.Count != sr.Count || !bytes.Equal(w.checksum(), sr.Checksum) {
		h.Log(fmt.Sprintf("leader and helper disagree about window %s (%d vs %d reports)", fmtWindow(c.Window), sr.Count, w.Count))
		return nil, wire.CodeMismatch, "the leader and the helper counted different reports"
	}
	ss, err := w.seal(h.Task, h.V, c.Window, RoleHelper)
	if err != nil {
		return nil, wire.CodeBusy, err.Error()
	}
	share := w.Share
	w.Released, w.CollectNonce, w.Share = ss, c.Nonce, nil
	for k, win := range h.st.Seen {
		if win == c.Window {
			delete(h.st.Seen, k)
		}
	}
	if err := h.save(); err != nil {
		w.Released, w.CollectNonce, w.Share = nil, nil, share
		return nil, wire.CodeBusy, "could not record the release"
	}
	h.Log(fmt.Sprintf("window %s: sealed share released (%d reports)", fmtWindow(c.Window), w.Count))
	return ss, "", ""
}

// Handle answers one request from the leader. Anything without the
// leader's MAC is refused: only the leader may talk to the helper.
func (h *Helper) Handle(req *wire.Request) *wire.Response {
	if req.Task != h.Task.ID {
		return wire.Fail(req.Req, wire.CodeWrongTask, "this helper runs another task")
	}
	if req.Type != wire.Aggregate && req.Type != wire.AggShare {
		return wire.Fail(req.Req, wire.CodeBadRequest, "the helper only talks to the leader")
	}
	if !task.CheckMAC(h.auth, "L>H", req.Type, req.Req, req.Body, req.MAC) {
		return wire.Fail(req.Req, wire.CodeAuth, "request not from this task's leader")
	}
	var v any
	var code, msg string
	if req.Type == wire.Aggregate {
		v, code, msg = h.aggregate(req.Body)
	} else {
		v, code, msg = h.aggShare(req.Body)
	}
	if code != "" {
		return wire.Fail(req.Req, code, msg)
	}
	resp := wire.OKResp(req.Req)
	resp.Body = wire.Encode(v)
	resp.MAC = task.MAC(h.auth, "H>L", req.Type, req.Req, resp.Body)
	return resp
}

// Counts returns the windows the helper holds and how many valid reports.
func (h *Helper) Counts() (windows int, reports uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, w := range h.st.Windows {
		windows++
		reports += w.Count
	}
	return
}

// Serve answers the leader until ctx ends (nil) or the Nym client fails.
func (h *Helper) Serve(ctx context.Context, mux *rpc.Mux) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	sem := make(chan struct{}, 8)
	for in := range mux.Requests {
		sem <- struct{}{}
		wg.Add(1)
		go func(in rpc.Incoming) {
			defer func() { <-sem; wg.Done() }()
			resp := h.Handle(in.Req)
			if !resp.OK {
				h.Log(fmt.Sprintf("refused %s: %s", in.Req.Type, resp.Code))
			}
			if err := mux.Reply(ctx, in, resp); err != nil && ctx.Err() == nil {
				h.Log("reply failed: " + err.Error())
			}
		}(in)
	}
	if ctx.Err() != nil {
		return nil
	}
	return mux.Err()
}
