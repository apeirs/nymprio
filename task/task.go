// Package task is the public description of one measurement: what is
// measured, who the two aggregators are (Nym addresses and the helper's
// encryption key), who may collect the result, and the batching rules.
// Everyone gets the same task.json; its fingerprint is what people compare.
package task

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/apeirs/nymprio/vdaf"
)

// Version of the task format and the wire protocol.
const Version = 1

// MinWindow is the shortest batch window: shorter windows make it easy to
// line up a report with the moment someone was seen online.
const MinWindow = 60 * time.Second

// HardMinBatch is the smallest minimum batch size accepted at all. The
// README asks for far more in real use; 2 exists for demos and tests.
const HardMinBatch = 2

// Task is the public task descriptor.
type Task struct {
	V           int       `json:"v"`
	ID          string    `json:"id"`
	Title       string    `json:"title"`
	Measurement vdaf.Spec `json:"measurement"`
	// Leader and Helper are the aggregators' Nym addresses. Clients only
	// ever talk to the leader; the leader talks to the helper.
	Leader string `json:"leader"`
	Helper string `json:"helper"`
	// HelperKey is the helper's HPKE (X25519) public key: client shares for
	// the helper are sealed to it, so the leader can't read them.
	HelperKey []byte `json:"helper_key"`
	// CollectorKey (HPKE) seals both aggregate shares to the collector;
	// CollectorSign (Ed25519) signs collection requests.
	CollectorKey  []byte `json:"collector_key"`
	CollectorSign []byte `json:"collector_sign"`
	// Reports are batched by time window; a window's total is released
	// once, after it ends, and only if it has at least MinBatch reports.
	WindowSeconds int64     `json:"window_seconds"`
	MinBatch      int       `json:"min_batch"`
	Start         time.Time `json:"start"`
	End           time.Time `json:"end"`
}

// NewID returns a random task id (64 hex digits).
func NewID() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// Window is the batch window length.
func (t *Task) Window() time.Duration { return time.Duration(t.WindowSeconds) * time.Second }

// Validate checks the descriptor is complete and sane.
func (t *Task) Validate() error {
	switch {
	case t.V != Version:
		return fmt.Errorf("task version %d, this nymprio speaks %d", t.V, Version)
	case len(t.ID) != 64 || strings.Trim(t.ID, "0123456789abcdef") != "":
		return errors.New("task id must be 64 lowercase hex digits")
	case t.Leader == "" || t.Helper == "":
		return errors.New("task needs a leader and a helper Nym address")
	case t.Leader == t.Helper:
		return errors.New("leader and helper must be different aggregators")
	case len(t.HelperKey) != 32 || len(t.CollectorKey) != 32:
		return errors.New("helper_key and collector_key must be 32-byte X25519 public keys")
	case len(t.CollectorSign) != ed25519.PublicKeySize:
		return errors.New("collector_sign must be an Ed25519 public key")
	case t.Window() < MinWindow:
		return fmt.Errorf("window must be at least %s", MinWindow)
	case t.MinBatch < HardMinBatch:
		return fmt.Errorf("min_batch must be at least %d", HardMinBatch)
	case !t.End.After(t.Start):
		return errors.New("end must be after start")
	}
	if _, err := vdaf.New(t.Measurement, t.ID); err != nil {
		return fmt.Errorf("measurement: %w", err)
	}
	return nil
}

// VDAF returns the task's Prio3 instance.
func (t *Task) VDAF() (vdaf.VDAF, error) { return vdaf.New(t.Measurement, t.ID) }

// Fingerprint is a short hash of the whole descriptor (addresses and keys
// included) for people to compare out of band.
func (t *Task) Fingerprint() string {
	b, _ := json.Marshal(t)
	h := sha256.Sum256(b)
	x := hex.EncodeToString(h[:10])
	return x[0:4] + "-" + x[4:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20]
}

// WindowStart returns the start (Unix seconds) of the window holding at,
// and false if at is outside the task.
func (t *Task) WindowStart(at time.Time) (int64, bool) {
	if at.Before(t.Start) || !at.Before(t.End) {
		return 0, false
	}
	k := (at.Unix() - t.Start.Unix()) / t.WindowSeconds
	return t.Start.Unix() + k*t.WindowSeconds, true
}

// ValidWindow reports whether w is the start of one of the task's windows.
func (t *Task) ValidWindow(w int64) bool {
	s := t.Start.Unix()
	return w >= s && w < t.End.Unix() && (w-s)%t.WindowSeconds == 0
}

// WindowEnd is when window w closes (the task end for the last one).
func (t *Task) WindowEnd(w int64) time.Time {
	e := time.Unix(w+t.WindowSeconds, 0)
	if e.After(t.End) {
		return t.End
	}
	return e
}

// Write saves the descriptor as indented JSON.
func (t *Task) Write(path string) error {
	b, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// Load reads and validates a task file.
func Load(path string) (*Task, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse decodes and validates a descriptor.
func Parse(b []byte) (*Task, error) {
	var t Task
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		return nil, fmt.Errorf("task: %w", err)
	}
	if err := t.Validate(); err != nil {
		return nil, fmt.Errorf("task: %w", err)
	}
	t.Start, t.End = t.Start.UTC(), t.End.UTC()
	return &t, nil
}

// CollectGrace is how long after a window ends before its total may be
// released: reports sent just before the end are still crossing the
// mixnet (and may be resent), and the leader drops what arrives after.
const CollectGrace = 2 * time.Minute
