// Package client is the side of nymprio that runs on the users' and the
// collector's machines: it splits a measurement into shares and uploads
// them, asks for window counts, and collects and opens a window's total.
// Every request goes to the leader over the mixnet with reply SURBs, so
// neither aggregator learns where a report came from.
package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/apeirs/nymprio/rpc"
	"github.com/apeirs/nymprio/task"
	"github.com/apeirs/nymprio/vdaf"
	"github.com/apeirs/nymprio/wire"
)

// MakeReport splits measurement m (already parsed for the task's VDAF) for
// the window starting at window. The leader gets its share in the clear,
// the helper's share is sealed to the helper's key and bound to this report.
func MakeReport(t *task.Task, v vdaf.VDAF, m uint64, window int64) (*wire.Report, error) {
	r := &wire.Report{ID: make([]byte, 16), Window: window}
	if _, err := rand.Read(r.ID); err != nil {
		return nil, err
	}
	rnd := make([]byte, v.RandSize())
	if _, err := rand.Read(rnd); err != nil {
		return nil, err
	}
	var nonce [16]byte
	copy(nonce[:], r.ID)
	pub, ls, hs, err := v.Shard(m, &nonce, rnd)
	if err != nil {
		return nil, err
	}
	sealed, err := task.Seal(t.HelperKey, task.InfoHelperShare, task.ReportAAD(t.ID, r.ID, window, pub), hs)
	if err != nil {
		return nil, err
	}
	r.Public, r.Leader, r.Helper = pub, ls, sealed
	return r, nil
}

// Upload sends a report to the task's leader.
func Upload(ctx context.Context, mux *rpc.Mux, t *task.Task, r *wire.Report, p rpc.Policy) (*wire.Response, error) {
	req := &wire.Request{V: wire.Version, Task: t.ID, Type: wire.Upload, Req: rpc.NewReqID(), Report: r}
	return mux.Call(ctx, t.Leader, req, p)
}

// Status asks the leader for its per-window counts.
func Status(ctx context.Context, mux *rpc.Mux, t *task.Task, p rpc.Policy) (*wire.StatusInfo, error) {
	req := &wire.Request{V: wire.Version, Task: t.ID, Type: wire.Status, Req: rpc.NewReqID()}
	resp, err := mux.Call(ctx, t.Leader, req, p)
	if err != nil {
		return nil, err
	}
	if resp.Status == nil {
		return nil, errors.New("leader sent no status")
	}
	return resp.Status, nil
}

// CollectNonce is the nonce for collecting window w. It is derived from
// the collector's signing key, so asking again for the same window (after
// a lost answer, or from a second run) is the very same request and gets
// the stored answer, while nobody else can make a valid one.
func CollectNonce(k *task.CollectorKeys, taskID string, w int64) []byte {
	m := hmac.New(sha256.New, k.SignPrivate)
	m.Write([]byte("nymprio/v1 collect nonce\x00" + taskID + "\x00"))
	m.Write(binary.BigEndian.AppendUint64(nil, uint64(w)))
	return m.Sum(nil)[:16]
}

// Result is an opened window total.
type Result struct {
	Window  int64
	Reports uint64
	Values  []uint64 // count/sum: one value; histogram: one per bucket
}

// Collect asks the leader to release window w and opens both sealed
// shares. The two aggregators must report the same count and checksum,
// or the result is refused.
func Collect(ctx context.Context, mux *rpc.Mux, t *task.Task, v vdaf.VDAF, k *task.CollectorKeys, w int64, p rpc.Policy) (*Result, error) {
	nonce := CollectNonce(k, t.ID, w)
	c := &wire.CollectReq{Window: w, Nonce: nonce,
		Sig: ed25519.Sign(ed25519.PrivateKey(k.SignPrivate), task.CollectMessage(t.ID, w, nonce))}
	req := &wire.Request{V: wire.Version, Task: t.ID, Type: wire.Collect, Req: rpc.NewReqID(), Collect: c}
	resp, err := mux.Call(ctx, t.Leader, req, p)
	if err != nil {
		return nil, err
	}
	if resp.Collection == nil {
		return nil, errors.New("leader sent no collection")
	}
	return Open(t, v, k, w, resp.Collection)
}

// Open checks and decrypts a collection.
func Open(t *task.Task, v vdaf.VDAF, k *task.CollectorKeys, w int64, col *wire.Collection) (*Result, error) {
	l, h := col.Leader, col.Helper
	if col.Window != w || l.Window != w || h.Window != w {
		return nil, errors.New("collection is for another window")
	}
	if l.Count != h.Count || !bytes.Equal(l.Checksum, h.Checksum) {
		return nil, errors.New("the aggregators' shares cover different reports")
	}
	if l.Count < uint64(t.MinBatch) {
		return nil, fmt.Errorf("collection has %d reports, under the task's minimum of %d", l.Count, t.MinBatch)
	}
	ls, err := task.Open(k.HPKEPrivate, task.InfoAggShare, task.AggAAD(t.ID, w, "leader", l.Count, l.Checksum), l.Sealed)
	if err != nil {
		return nil, errors.New("leader share does not open: " + err.Error())
	}
	hs, err := task.Open(k.HPKEPrivate, task.InfoAggShare, task.AggAAD(t.ID, w, "helper", h.Count, h.Checksum), h.Sealed)
	if err != nil {
		return nil, errors.New("helper share does not open: " + err.Error())
	}
	vals, err := v.Unshard(ls, hs, l.Count)
	if err != nil {
		return nil, err
	}
	return &Result{Window: w, Reports: l.Count, Values: vals}, nil
}

// Jitter returns a random delay in [0, max): clients that report at the
// same moment (cron at the top of the hour) are easy to line up with the
// leader's traffic; a random delay spreads them out.
func Jitter(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	return time.Duration(binary.BigEndian.Uint64(b[:]) % uint64(max))
}
