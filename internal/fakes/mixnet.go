// Package fakes is an in-memory stand-in for the Nym mixnet with the same
// sender-anonymity contract as the real one: a recipient gets a sender tag,
// never the sender's address, and can answer only through it.
package fakes

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"github.com/apeirs/nymprio/nym"
)

// Mixnet routes messages between fake clients.
type Mixnet struct {
	mu      sync.Mutex
	clients map[string]*Client
	tags    map[string]*Client // sender tag -> sender
	// DropTo drops the next N messages addressed to an address (lost
	// packets); DropReplies drops the next N replies (lost SURB answers).
	DropTo      map[string]int
	DropReplies int
	// Sent records every (from, to) pair the network carried, for tests
	// that check what an observer at an aggregator could link.
	Sent []Hop
}

// Hop is one message as the network saw it.
type Hop struct{ From, To string }

func New() *Mixnet {
	return &Mixnet{clients: map[string]*Client{}, tags: map[string]*Client{}, DropTo: map[string]int{}}
}

// Client is a fake Nym client.
type Client struct {
	net    *Mixnet
	addr   string
	in     chan nym.Message
	closed bool
	dead   chan struct{}
	// Closes counts Close calls.
	Closes int
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// NewClient makes a client with a fresh random address.
func (m *Mixnet) NewClient() *Client {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := &Client{net: m, addr: randHex(8) + "." + randHex(8) + "@" + randHex(8), in: make(chan nym.Message, 256), dead: make(chan struct{})}
	m.clients[c.addr] = c
	return c
}

// NewClientAt makes a client with a given address (an aggregator that
// restarts keeps its address).
func (m *Mixnet) NewClientAt(addr string) *Client {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := &Client{net: m, addr: addr, in: make(chan nym.Message, 256), dead: make(chan struct{})}
	m.clients[addr] = c
	return c
}

// Online reports whether some open client holds addr.
func (m *Mixnet) Online(addr string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.clients[addr]
	return c != nil && !c.closed
}

func (c *Client) Address() string { return c.addr }

func (c *Client) SendAnonymous(ctx context.Context, to string, data []byte, surbs int) error {
	if surbs < 1 {
		return errors.New("need reply SURBs")
	}
	m := c.net
	m.mu.Lock()
	defer m.mu.Unlock()
	if c.closed {
		return errors.New("client closed")
	}
	m.Sent = append(m.Sent, Hop{c.addr, to})
	if m.DropTo[to] > 0 {
		m.DropTo[to]--
		return nil
	}
	dst := m.clients[to]
	if dst == nil || dst.closed {
		return nil // the real mixnet doesn't tell you either
	}
	tag := randHex(11)
	m.tags[tag] = c
	dst.in <- nym.Message{Data: append([]byte(nil), data...), SenderTag: tag}
	return nil
}

func (c *Client) Reply(ctx context.Context, tag string, data []byte) error {
	m := c.net
	m.mu.Lock()
	defer m.mu.Unlock()
	if c.closed {
		return errors.New("client closed")
	}
	dst := m.tags[tag]
	if dst == nil {
		return fmt.Errorf("unknown sender tag %q", tag)
	}
	if m.DropReplies > 0 {
		m.DropReplies--
		return nil
	}
	if dst.closed {
		return nil
	}
	dst.in <- nym.Message{Data: append([]byte(nil), data...)}
	return nil
}

// Fail simulates nym-client dying: Recv returns an error from now on and
// messages to this address are lost.
func (c *Client) Fail() {
	c.net.mu.Lock()
	defer c.net.mu.Unlock()
	if !c.closed {
		c.closed = true
		close(c.dead)
	}
}

func (c *Client) Recv(ctx context.Context) (nym.Message, error) {
	select {
	case msg := <-c.in:
		return msg, nil
	case <-c.dead:
		return nym.Message{}, errors.New("nym-client websocket: connection lost")
	case <-ctx.Done():
		return nym.Message{}, ctx.Err()
	}
}

func (c *Client) Close() error {
	c.net.mu.Lock()
	defer c.net.mu.Unlock()
	c.Closes++
	if !c.closed {
		c.closed = true
		close(c.dead)
	}
	return nil
}

// LoseTo makes the next n messages to address to get lost.
func (m *Mixnet) LoseTo(to string, n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.DropTo[to] = n
}

// LoseReplies makes the next n replies get lost.
func (m *Mixnet) LoseReplies(n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.DropReplies = n
}

// Hops returns a copy of what the network carried so far.
func (m *Mixnet) Hops() []Hop {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Hop(nil), m.Sent...)
}
