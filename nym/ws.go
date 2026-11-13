package nym

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/coder/websocket"
)

// Message is one message received from the mixnet.
type Message struct {
	Data []byte
	// SenderTag is set when the sender attached reply SURBs: Reply with it
	// to answer without ever learning the sender's address.
	SenderTag string
	// Err is set instead of Data when nym-client reported an error (for
	// example a reply whose SURBs ran out). The connection stays usable.
	Err *ClientError
}

// ClientError is an error message from nym-client itself.
type ClientError struct{ Msg string }

func (e *ClientError) Error() string { return "nym-client: " + e.Msg }

// Transport is what nymprio needs from a Nym client. *Client implements it
// for real; tests use an in-memory mixnet.
type Transport interface {
	Address() string
	// SendAnonymous sends data to a Nym address with surbs reply SURBs, so
	// the recipient can answer without learning who sent it.
	SendAnonymous(ctx context.Context, to string, data []byte, surbs int) error
	// Reply answers a message through the SURBs its sender attached.
	Reply(ctx context.Context, senderTag string, data []byte) error
	Recv(ctx context.Context) (Message, error)
	Close() error
}

// WS speaks nym-client's JSON websocket API: selfAddress, sendAnonymous,
// reply and received. Exactly one reader goroutine owns the socket.
type WS struct {
	conn    *websocket.Conn
	addr    string
	in      chan Message
	errc    chan error
	wmu     sync.Mutex
	closeMu sync.Once
	stop    context.CancelFunc
}

type wsOut struct {
	Type       string `json:"type"`
	Recipient  string `json:"recipient,omitempty"`
	Message    string `json:"message,omitempty"`
	ReplySurbs int    `json:"replySurbs,omitempty"`
	SenderTag  string `json:"senderTag,omitempty"`
}

type wsIn struct {
	Type      string  `json:"type"`
	Address   string  `json:"address"`
	Message   string  `json:"message"`
	SenderTag *string `json:"senderTag"`
}

// MaxMessage bounds what nymprio accepts from its client (an aggregation job of a
// few thousand reports fits).
const MaxMessage = 8 << 20

// DialWS connects to a nym-client websocket and asks for its own address.
func DialWS(ctx context.Context, url string) (*WS, error) {
	conn, _, err := websocket.Dial(ctx, url, nil)
	if err != nil {
		return nil, fmt.Errorf("nym-client websocket %s: %w", url, err)
	}
	conn.SetReadLimit(MaxMessage + 64<<10)
	rctx, stop := context.WithCancel(context.Background())
	w := &WS{conn: conn, in: make(chan Message, 64), errc: make(chan error, 1), stop: stop}
	addrc := make(chan string, 1)
	go w.readLoop(rctx, addrc)
	if err := w.write(ctx, wsOut{Type: "selfAddress"}); err != nil {
		w.Close()
		return nil, err
	}
	select {
	case a := <-addrc:
		w.addr = a
		return w, nil
	case err := <-w.errc:
		w.Close()
		return nil, err
	case <-ctx.Done():
		w.Close()
		return nil, fmt.Errorf("nym-client did not tell its address: %w", ctx.Err())
	}
}

func (w *WS) readLoop(ctx context.Context, addrc chan string) {
	defer close(w.in)
	for {
		_, b, err := w.conn.Read(ctx)
		if err != nil {
			select {
			case w.errc <- fmt.Errorf("nym-client websocket: %w", err):
			default:
			}
			return
		}
		var m wsIn
		if err := json.Unmarshal(b, &m); err != nil {
			continue
		}
		switch m.Type {
		case "selfAddress":
			select {
			case addrc <- m.Address:
			default:
			}
		case "received":
			msg := Message{Data: []byte(m.Message)}
			if m.SenderTag != nil {
				msg.SenderTag = *m.SenderTag
			}
			select {
			case w.in <- msg:
			case <-ctx.Done():
				return
			}
		case "error":
			select {
			case w.in <- Message{Err: &ClientError{m.Message}}:
			case <-ctx.Done():
				return
			}
		}
	}
}

func (w *WS) write(ctx context.Context, o wsOut) error {
	b, err := json.Marshal(o)
	if err != nil {
		return err
	}
	w.wmu.Lock()
	defer w.wmu.Unlock()
	return w.conn.Write(ctx, websocket.MessageText, b)
}

func (w *WS) Address() string { return w.addr }

func (w *WS) SendAnonymous(ctx context.Context, to string, data []byte, surbs int) error {
	if surbs < 1 {
		return errors.New("SendAnonymous needs at least one reply SURB")
	}
	return w.write(ctx, wsOut{Type: "sendAnonymous", Recipient: to, Message: string(data), ReplySurbs: surbs})
}

func (w *WS) Reply(ctx context.Context, tag string, data []byte) error {
	if tag == "" {
		return errors.New("no sender tag to reply to")
	}
	return w.write(ctx, wsOut{Type: "reply", SenderTag: tag, Message: string(data)})
}

// Recv returns the next received message (or nym-client's error report, as
// Message.Err). A non-nil error means the connection is gone. Messages that
// arrived before the connection broke are still delivered first: the reader
// closes w.in only after queueing them.
func (w *WS) Recv(ctx context.Context) (Message, error) {
	select {
	case m, ok := <-w.in:
		if !ok {
			select {
			case err := <-w.errc:
				return Message{}, err
			default:
				return Message{}, errors.New("nym-client websocket closed")
			}
		}
		return m, nil
	case <-ctx.Done():
		return Message{}, ctx.Err()
	}
}

func (w *WS) Close() error {
	w.closeMu.Do(func() {
		w.stop()
		_ = w.conn.Close(websocket.StatusNormalClosure, "")
	})
	return nil
}
