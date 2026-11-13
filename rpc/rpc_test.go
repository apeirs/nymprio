package rpc

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/apeirs/nymprio/internal/fakes"
	"github.com/apeirs/nymprio/nym"
	"github.com/apeirs/nymprio/wire"
)

var fast = Policy{Surbs: 3, Attempt: 100 * time.Millisecond, Attempts: 3}

func req(id string) *wire.Request {
	return &wire.Request{V: wire.Version, Task: "t", Type: wire.Status, Req: id}
}

// echo answers every request with OK (or the code in answer) until ctx ends.
func echo(ctx context.Context, m *Mux, seen chan<- []byte, answer string) {
	for in := range m.Requests {
		if seen != nil {
			seen <- wire.Encode(in.Req)
		}
		resp := wire.OKResp(in.Req.Req)
		if answer != "" {
			resp = wire.Fail(in.Req.Req, answer, "no")
		}
		_ = m.Reply(ctx, in, resp)
	}
}

func TestCallRetriesIdentically(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	net := fakes.New()
	srv := New(ctx, net.NewClientAt("srv"), true, nil)
	seen := make(chan []byte, 10)
	go echo(ctx, srv, seen, "")
	cli := New(ctx, net.NewClient(), false, nil)
	net.LoseTo("srv", 1)
	net.LoseReplies(1)
	tries := 0
	p := fast
	p.OnRetry = func(int) { tries++ }
	if _, err := cli.Call(ctx, "srv", req("abc"), p); err != nil {
		t.Fatal(err)
	}
	if tries != 2 {
		t.Fatalf("%d retries, want 2 (one lost request, one lost answer)", tries)
	}
	// The server saw only the second send (the first was lost) and every
	// send was the same bytes.
	got := <-seen
	if !bytes.Equal(got, wire.Encode(req("abc"))) {
		t.Fatal("resend differs")
	}
}

func TestCallErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	net := fakes.New()
	srv := New(ctx, net.NewClientAt("srv"), true, nil)
	go echo(ctx, srv, nil, wire.CodeTooFew)
	cli := New(ctx, net.NewClient(), false, nil)
	_, err := cli.Call(ctx, "srv", req("x"), fast)
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != wire.CodeTooFew {
		t.Fatalf("got %v", err)
	}
	if _, err := cli.Call(ctx, "nobody", req("y"), fast); !errors.Is(err, ErrNoAnswer) {
		t.Fatalf("got %v", err)
	}
	if _, err := cli.Call(ctx, "srv", req(""), fast); err == nil {
		t.Fatal("request without id accepted")
	}
}

// dying is a transport that delivers the answer to the first send and
// then dies, and returns from SendAnonymous only after the reader has seen
// both: when Call looks, the answer and the end are both ready.
type dying struct {
	in   chan nym.Message
	dead chan struct{}
	mux  *Mux
}

func (s *dying) Address() string { return "me" }
func (s *dying) SendAnonymous(ctx context.Context, to string, data []byte, surbs int) error {
	r, _ := wire.DecodeRequest(data)
	s.in <- nym.Message{Data: wire.Encode(wire.OKResp(r.Req))}
	close(s.dead)
	<-s.mux.Done()
	return nil
}
func (s *dying) Reply(context.Context, string, []byte) error { return nil }
func (s *dying) Recv(ctx context.Context) (nym.Message, error) {
	select {
	case m := <-s.in:
		return m, nil
	case <-s.dead:
		select { // deliver a pending answer before reporting the end
		case m := <-s.in:
			return m, nil
		default:
		}
		return nym.Message{}, errors.New("gone")
	}
}
func (s *dying) Close() error { return nil }

func TestAnswerBeforeDeathWins(t *testing.T) {
	for i := 0; i < 200; i++ {
		s := &dying{in: make(chan nym.Message, 1), dead: make(chan struct{})}
		s.mux = New(context.Background(), s, false, nil)
		if _, err := s.mux.Call(context.Background(), "x", req("q"), Policy{Surbs: 1, Attempt: time.Second, Attempts: 1}); err != nil {
			t.Fatalf("run %d: an answer that arrived before the client died was dropped: %v", i, err)
		}
	}
}

// A server that never takes requests off its queue must still deliver
// answers to its own calls.
func TestFullQueueDoesNotBlockAnswers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	net := fakes.New()
	busy := New(ctx, net.NewClientAt("busy"), true, nil) // nobody reads busy.Requests
	other := New(ctx, net.NewClientAt("other"), true, nil)
	go echo(ctx, other, nil, "")
	spam := net.NewClient()
	for i := 0; i < 200; i++ {
		if err := spam.SendAnonymous(ctx, "busy", wire.Encode(req("s")), 1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := busy.Call(ctx, "other", req("mine"), Policy{Surbs: 1, Attempt: 2 * time.Second, Attempts: 1}); err != nil {
		t.Fatalf("answer not delivered while the queue is full: %v", err)
	}
}
