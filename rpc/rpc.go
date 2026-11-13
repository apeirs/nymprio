// Package rpc runs request/answer exchanges over one Nym client: requests
// go out with reply SURBs (the other side never learns our address) and
// answers come back through them. One goroutine reads the client; answers
// are matched to calls by request id, and requests from others (messages
// that carry a sender tag) go to Requests for a server to handle.
package rpc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/apeirs/nymprio/nym"
	"github.com/apeirs/nymprio/wire"
)

// Incoming is a request someone sent us, with the tag to answer through.
type Incoming struct {
	Req       *wire.Request
	SenderTag string
}

// Mux owns one Nym transport.
type Mux struct {
	T   nym.Transport
	Log func(string)
	// Requests receives incoming requests; it is closed when the transport
	// fails or the context ends. Nil Requests (a client-only Mux) drops them.
	Requests chan Incoming

	mu      sync.Mutex
	waiting map[string]chan *wire.Response
	err     error
	done    chan struct{}
}

// New starts reading t. serve=true makes the Requests channel.
func New(ctx context.Context, t nym.Transport, serve bool, log func(string)) *Mux {
	if log == nil {
		log = func(string) {}
	}
	m := &Mux{T: t, Log: log, waiting: map[string]chan *wire.Response{}, done: make(chan struct{})}
	if serve {
		m.Requests = make(chan Incoming, 64)
	}
	go m.read(ctx)
	return m
}

func (m *Mux) read(ctx context.Context) {
	defer func() {
		if m.Requests != nil {
			close(m.Requests)
		}
		close(m.done)
	}()
	for {
		msg, err := m.T.Recv(ctx)
		if err != nil {
			m.mu.Lock()
			m.err = err
			m.mu.Unlock()
			return
		}
		if msg.Err != nil {
			m.Log("nym-client reported: " + msg.Err.Msg)
			continue
		}
		if msg.SenderTag != "" {
			req, err := wire.DecodeRequest(msg.Data)
			if err != nil {
				m.Log("ignored a message: " + err.Error())
				continue
			}
			if m.Requests == nil {
				continue
			}
			// Never block here: this goroutine also delivers the answers that
			// busy handlers are waiting for. A full queue drops the request;
			// its sender resends it.
			select {
			case m.Requests <- Incoming{req, msg.SenderTag}:
			default:
				m.Log(fmt.Sprintf("busy: dropped a %s request (the sender will retry)", req.Type))
			}
			continue
		}
		resp, err := wire.DecodeResponse(msg.Data)
		if err != nil {
			if req, rerr := wire.DecodeRequest(msg.Data); rerr == nil {
				m.Log(fmt.Sprintf("ignored a %s request sent without reply SURBs", req.Type))
			}
			continue
		}
		m.mu.Lock()
		ch := m.waiting[resp.Req]
		m.mu.Unlock()
		if ch != nil {
			select {
			case ch <- resp:
			default: // an answer to a retry we already have
			}
		}
	}
}

// Err is why reading stopped (nil while it runs).
func (m *Mux) Err() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.err
}

// Done is closed when reading stopped.
func (m *Mux) Done() <-chan struct{} { return m.done }

// Reply answers an incoming request.
func (m *Mux) Reply(ctx context.Context, in Incoming, resp *wire.Response) error {
	return m.T.Reply(ctx, in.SenderTag, wire.Encode(resp))
}

// NewReqID returns a random request id.
func NewReqID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Policy is how hard Call tries.
type Policy struct {
	Surbs    int           // reply SURBs per send
	Attempt  time.Duration // wait per try
	Attempts int           // tries; each resends the identical request
	// OnRetry, if set, is told before each resend.
	OnRetry func(try int)
}

// DefaultPolicy: 10 SURBs, 3 tries of 40 s.
var DefaultPolicy = Policy{Surbs: 10, Attempt: 40 * time.Second, Attempts: 3}

// ErrNoAnswer means no answer came back in time.
var ErrNoAnswer = errors.New("no answer through the mixnet")

// RemoteError is a refusal from the other side.
type RemoteError struct{ Code, Msg string }

func (e *RemoteError) Error() string { return e.Msg + " (" + e.Code + ")" }

// Call sends r to address to and waits for its answer. r.Req must be set;
// retries resend the identical request, so the other side must treat a
// repeat as the same request.
func (m *Mux) Call(ctx context.Context, to string, r *wire.Request, p Policy) (*wire.Response, error) {
	if r.Req == "" {
		return nil, errors.New("request without id")
	}
	ch := make(chan *wire.Response, 1)
	m.mu.Lock()
	m.waiting[r.Req] = ch
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.waiting, r.Req)
		m.mu.Unlock()
	}()
	data := wire.Encode(r)
	for try := 1; try <= p.Attempts; try++ {
		if try > 1 && p.OnRetry != nil {
			p.OnRetry(try)
		}
		if err := m.T.SendAnonymous(ctx, to, data, p.Surbs); err != nil {
			return nil, err
		}
		t := time.NewTimer(p.Attempt)
		select {
		case resp := <-ch:
			t.Stop()
			if !resp.OK {
				return resp, &RemoteError{resp.Code, resp.Error}
			}
			return resp, nil
		case <-m.done:
			t.Stop()
			select { // an answer that arrived just before the end wins
			case resp := <-ch:
				if !resp.OK {
					return resp, &RemoteError{resp.Code, resp.Error}
				}
				return resp, nil
			default:
			}
			if err := m.Err(); err != nil {
				return nil, err
			}
			return nil, errors.New("nym client stopped")
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
	return nil, ErrNoAnswer
}
