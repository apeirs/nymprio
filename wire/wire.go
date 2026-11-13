// Package wire is the JSON that travels through the mixnet between
// clients, the collector and the two aggregators.
package wire

import (
	"encoding/json"
	"errors"
)

// Version of the protocol.
const Version = 1

// Request types.
const (
	// From anyone to the leader.
	Upload  = "upload"  // a client's report
	Status  = "status"  // window counts
	Collect = "collect" // the collector releases one window's total
	// From the leader to the helper (MAC'd with the shared key).
	Aggregate = "aggregate" // check and add a batch of reports
	AggShare  = "agg_share" // seal the helper's aggregate share for the collector
)

// Request is any message that expects an answer through reply SURBs.
type Request struct {
	V       int         `json:"v"`
	Task    string      `json:"task"`
	Type    string      `json:"type"`
	Req     string      `json:"req"`
	Report  *Report     `json:"report,omitempty"`
	Collect *CollectReq `json:"collect,omitempty"`
	// Body and MAC carry leader->helper requests (a JSON Job or
	// ShareRequest), authenticated with the key both aggregators derive
	// from the verify key.
	Body []byte `json:"body,omitempty"`
	MAC  []byte `json:"mac,omitempty"`
}

// Report is one client measurement, split.
type Report struct {
	ID     []byte `json:"id"`     // 16 random bytes, also the VDAF nonce
	Window int64  `json:"window"` // start of its batch window (Unix s)
	Public []byte `json:"public,omitempty"`
	Leader []byte `json:"leader"` // the leader's input share
	Helper []byte `json:"helper"` // HPKE-sealed to the helper
}

// CollectReq is the collector's signed release of one window.
type CollectReq struct {
	Window int64  `json:"window"`
	Nonce  []byte `json:"nonce"`
	Sig    []byte `json:"sig"`
}

// Job is a batch of reports the leader asks the helper to check.
type Job struct {
	ID    string    `json:"id"`
	Items []JobItem `json:"items"`
}

// JobItem is one report as the helper sees it: never the leader's share,
// only the leader's prep share (which reveals nothing on its own).
type JobItem struct {
	ID       []byte `json:"id"`
	Window   int64  `json:"window"`
	Public   []byte `json:"public,omitempty"`
	Helper   []byte `json:"helper"`
	LeaderPS []byte `json:"leader_ps"`
}

// JobAnswer is the helper's verdict per item.
type JobAnswer struct {
	Job   string      `json:"job"`
	Items []JobResult `json:"items"`
}

// JobResult carries the helper's prep share, or why it refused.
type JobResult struct {
	ID       []byte `json:"id"`
	HelperPS []byte `json:"helper_ps,omitempty"`
	Reject   string `json:"reject,omitempty"`
}

// ShareRequest asks the helper for its sealed aggregate share of a window.
type ShareRequest struct {
	Collect  CollectReq `json:"collect"`
	Count    uint64     `json:"count"`
	Checksum []byte     `json:"checksum"`
}

// SealedShare is one aggregator's share of a window's total, sealed to the
// collector, with the count and checksum of the reports in it.
type SealedShare struct {
	Window   int64  `json:"window"`
	Count    uint64 `json:"count"`
	Checksum []byte `json:"checksum"`
	Sealed   []byte `json:"sealed"`
}

// Collection is the leader's answer to a collect request.
type Collection struct {
	Window int64       `json:"window"`
	Leader SealedShare `json:"leader"`
	Helper SealedShare `json:"helper"`
}

// WindowStatus is what anyone may learn about a window: report counts.
type WindowStatus struct {
	Start     int64 `json:"start"`
	Accepted  int   `json:"accepted"`
	Pending   int   `json:"pending"`
	Rejected  int   `json:"rejected"`
	Collected bool  `json:"collected,omitempty"`
}

// StatusInfo is the answer to a status request.
type StatusInfo struct {
	Now     int64          `json:"now"`
	Windows []WindowStatus `json:"windows"`
}

// Response answers a Request.
type Response struct {
	V          int         `json:"v"`
	Req        string      `json:"req"`
	OK         bool        `json:"ok"`
	Code       string      `json:"code,omitempty"`
	Error      string      `json:"error,omitempty"`
	Repeat     bool        `json:"repeat,omitempty"`
	Status     *StatusInfo `json:"status,omitempty"`
	Collection *Collection `json:"collection,omitempty"`
	Body       []byte      `json:"body,omitempty"`
	MAC        []byte      `json:"mac,omitempty"`
}

// Refusal codes.
const (
	CodeBadRequest  = "bad_request"
	CodeWrongTask   = "wrong_task"
	CodeWindow      = "bad_window"        // outside the task, in the future, or already released
	CodeDuplicate   = "duplicate"         // report id reused with different content
	CodeMalformed   = "malformed"         // shares don't parse
	CodeAuth        = "unauthorized"      // bad signature or MAC
	CodeOpen        = "window_open"       // the window hasn't ended yet
	CodeTooFew      = "too_few"           // fewer than min_batch accepted reports
	CodeCollected   = "already_collected" // released before, by another request
	CodeMismatch    = "batch_mismatch"    // aggregators disagree about the batch
	CodeUnavailable = "helper_unavailable"
	CodeBusy        = "busy"
)

// Encode marshals a message (it cannot fail for these types).
func Encode(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// MaxRequest bounds an incoming request.
const MaxRequest = 4 << 20

// DecodeRequest parses a request.
func DecodeRequest(b []byte) (*Request, error) {
	if len(b) > MaxRequest {
		return nil, errors.New("request too large")
	}
	var r Request
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	if r.V != Version || r.Type == "" || r.Req == "" || len(r.Req) > 64 {
		return nil, errors.New("not a nymprio request")
	}
	return &r, nil
}

// DecodeResponse parses a response.
func DecodeResponse(b []byte) (*Response, error) {
	var r Response
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	if r.V != Version || r.Req == "" {
		return nil, errors.New("not a nymprio response")
	}
	return &r, nil
}

// Fail builds a refusal.
func Fail(req, code, msg string) *Response {
	return &Response{V: Version, Req: req, Code: code, Error: msg}
}

// OKResp builds an empty success.
func OKResp(req string) *Response { return &Response{V: Version, Req: req, OK: true} }
