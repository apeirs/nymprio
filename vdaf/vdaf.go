// Package vdaf wraps the Prio3 verifiable distributed aggregation functions
// of github.com/cloudflare/circl (draft-irtf-cfrg-vdaf-13) behind one
// byte-oriented interface, for exactly two aggregators (leader = 0,
// helper = 1).
//
// A client splits its measurement into two input shares plus a
// zero-knowledge proof that the measurement is valid (a 0/1 for count, at
// most Max for sum, one bucket for histogram). Each aggregator alone sees a
// share that looks random. Together they can check the proof (PrepInit on
// each side, Decide on both prep shares) without learning the value, and
// add up the shares of valid reports. Only the sum of both aggregate shares
// reveals anything: the total.
package vdaf

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Kinds of measurement.
const (
	Count     = "count"     // yes/no; the result is how many said yes
	Sum       = "sum"       // an integer 0..Max; the result is the sum
	Histogram = "histogram" // one of N buckets; the result is a count per bucket
)

// Spec describes the measurement a task collects.
type Spec struct {
	Kind string `json:"kind"`
	// Max is the largest value a sum report may hold.
	Max uint64 `json:"max,omitempty"`
	// Buckets names the histogram buckets.
	Buckets []string `json:"buckets,omitempty"`
}

// ErrInvalid means the two prep shares do not verify: the report's proof
// failed (a malformed or out-of-range measurement, or a tampered share).
var ErrInvalid = errors.New("report failed the validity proof")

// VDAF is one Prio3 instance with byte encodings of everything that crosses
// the network or is stored.
type VDAF interface {
	Spec() Spec
	// RandSize is how many random bytes Shard needs.
	RandSize() int
	// Shard splits measurement m into a public share and the leader's and
	// helper's input shares.
	Shard(m uint64, nonce *[16]byte, rnd []byte) (pub, leader, helper []byte, err error)
	// PrepInit is one aggregator's first step on a report: it returns the
	// state to keep and the prep share to give the other aggregator.
	PrepInit(vk *[32]byte, nonce *[16]byte, agg uint8, pub, share []byte) (State, []byte, error)
	// Decide combines both prep shares; ErrInvalid if the proof fails.
	Decide(leaderPS, helperPS []byte) ([]byte, error)
	// Next turns a state and the decided prep message into an output share.
	Next(st State, msg []byte) (Out, error)
	// AggUpdate adds an output share to an aggregate share (nil = empty).
	AggUpdate(agg []byte, out Out) ([]byte, error)
	// Unshard adds both aggregate shares and decodes the total.
	Unshard(leader, helper []byte, n uint64) ([]uint64, error)
}

// State and Out are opaque per-report values.
type (
	State any
	Out   any
)

// Context binds every share and proof to one task (the VDAF
// application context string).
func Context(taskID string) []byte { return []byte("nymprio/v1 " + taskID) }

// New returns the VDAF for spec, bound to taskID.
func New(spec Spec, taskID string) (VDAF, error) {
	ctx := Context(taskID)
	switch spec.Kind {
	case Count:
		if spec.Max != 0 || len(spec.Buckets) != 0 {
			return nil, errors.New("count takes no max and no buckets")
		}
		return newCount(spec, ctx)
	case Sum:
		if spec.Max == 0 || len(spec.Buckets) != 0 {
			return nil, errors.New("sum needs a max >= 1 and no buckets")
		}
		return newSum(spec, ctx)
	case Histogram:
		if len(spec.Buckets) < 2 || spec.Max != 0 {
			return nil, errors.New("histogram needs at least 2 buckets and no max")
		}
		if len(spec.Buckets) > 1000 {
			return nil, errors.New("at most 1000 buckets")
		}
		seen := map[string]bool{}
		for _, b := range spec.Buckets {
			if b == "" || seen[b] {
				return nil, fmt.Errorf("bucket names must be non-empty and distinct (%q)", b)
			}
			seen[b] = true
		}
		return newHistogram(spec, ctx)
	}
	return nil, fmt.Errorf("unknown kind %q (count, sum, histogram)", spec.Kind)
}

// ChunkLen is the histogram proof's chunk length: about sqrt(buckets), the
// size the VDAF draft recommends.
func ChunkLen(buckets int) uint {
	c := uint(1)
	for c*c < uint(buckets) {
		c++
	}
	return c
}

// Parse reads a measurement as a user types it: yes/no/1/0 for count, an
// integer for sum, a bucket name (any case) for histogram.
func Parse(spec Spec, s string) (uint64, error) {
	t := strings.TrimSpace(s)
	switch spec.Kind {
	case Count:
		switch strings.ToLower(t) {
		case "1", "yes", "y", "true":
			return 1, nil
		case "0", "no", "n", "false":
			return 0, nil
		}
		return 0, fmt.Errorf("%q: a count report is yes or no", s)
	case Sum:
		v, err := strconv.ParseUint(t, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("%q: a sum report is a whole number 0..%d", s, spec.Max)
		}
		if v > spec.Max {
			return 0, fmt.Errorf("%d is above this task's maximum %d", v, spec.Max)
		}
		return v, nil
	case Histogram:
		for i, b := range spec.Buckets {
			if b == t {
				return uint64(i), nil
			}
		}
		for i, b := range spec.Buckets {
			if strings.EqualFold(b, t) {
				return uint64(i), nil
			}
		}
		return 0, fmt.Errorf("%q is not one of the buckets: %s", s, strings.Join(spec.Buckets, ", "))
	}
	return 0, fmt.Errorf("unknown kind %q", spec.Kind)
}
