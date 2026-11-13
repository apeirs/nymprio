package vdaf

import (
	"errors"

	"github.com/cloudflare/circl/vdaf/prio3/count"
)

type vcount struct {
	spec Spec
	v    *count.Count
}

func newCount(spec Spec, ctx []byte) (*vcount, error) {
	v, err := count.New(2, ctx)
	if err != nil {
		return nil, err
	}
	return &vcount{spec: spec, v: v}, nil
}

func (x *vcount) Spec() Spec { return x.spec }

func (x *vcount) RandSize() int { p := x.v.Params(); return int(p.RandSize()) }

func (x *vcount) Shard(m uint64, nonce *[16]byte, rnd []byte) (pub, leader, helper []byte, err error) {
	if m > 1 {
		return nil, nil, nil, errors.New("a count report is 0 or 1")
	}
	meas := m == 1
	n := count.Nonce(*nonce)
	ps, shares, err := x.v.Shard(meas, &n, rnd)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(shares) != 2 {
		return nil, nil, nil, errors.New("expected two input shares")
	}
	if len(ps) > 0 {
		if pub, err = ps.MarshalBinary(); err != nil {
			return nil, nil, nil, err
		}
	}
	if leader, err = shares[0].MarshalBinary(); err != nil {
		return nil, nil, nil, err
	}
	if helper, err = shares[1].MarshalBinary(); err != nil {
		return nil, nil, nil, err
	}
	return pub, leader, helper, nil
}

func (x *vcount) PrepInit(vk *[32]byte, nonce *[16]byte, agg uint8, pub, share []byte) (State, []byte, error) {
	if agg > 1 {
		return nil, nil, errors.New("aggregator id must be 0 or 1")
	}
	p := x.v.Params()
	var ps count.PublicShare
	ps.New(&p)
	if p.JointRandLength() == 0 {
		if len(pub) != 0 {
			return nil, nil, errors.New("unexpected public share")
		}
	} else if err := ps.UnmarshalBinary(pub); err != nil {
		return nil, nil, errors.New("malformed public share")
	}
	var is count.InputShare
	is.New(&p, uint(agg))
	if err := is.UnmarshalBinary(share); err != nil {
		return nil, nil, errors.New("malformed input share")
	}
	k := count.VerifyKey(*vk)
	n := count.Nonce(*nonce)
	st, psh, err := x.v.PrepInit(&k, &n, agg, ps, is)
	if err != nil {
		return nil, nil, err
	}
	b, err := psh.MarshalBinary()
	return st, b, err
}

func (x *vcount) Decide(leaderPS, helperPS []byte) ([]byte, error) {
	p := x.v.Params()
	shares := make([]count.PrepShare, 2)
	for i, b := range [][]byte{leaderPS, helperPS} {
		shares[i].New(&p)
		if err := shares[i].UnmarshalBinary(b); err != nil {
			return nil, ErrInvalid
		}
	}
	msg, err := x.v.PrepSharesToPrep(shares)
	if err != nil {
		return nil, ErrInvalid
	}
	return msg.MarshalBinary()
}

func (x *vcount) Next(st State, mb []byte) (Out, error) {
	s, ok := st.(*count.PrepState)
	if !ok || s == nil {
		return nil, errors.New("bad prep state")
	}
	p := x.v.Params()
	msg := new(count.PrepMessage).New(&p)
	if p.JointRandLength() == 0 {
		if len(mb) != 0 {
			return nil, ErrInvalid
		}
	} else if err := msg.UnmarshalBinary(mb); err != nil {
		return nil, ErrInvalid
	}
	out, err := x.v.PrepNext(s, msg)
	if err != nil {
		return nil, ErrInvalid
	}
	return out, nil
}

func (x *vcount) AggUpdate(agg []byte, out Out) ([]byte, error) {
	o, ok := out.(*count.OutShare)
	if !ok || o == nil {
		return nil, errors.New("bad output share")
	}
	a := x.v.AggregateInit()
	if len(agg) > 0 {
		if err := a.UnmarshalBinary(agg); err != nil {
			return nil, errors.New("malformed aggregate share")
		}
	}
	x.v.AggregateUpdate(&a, o)
	return a.MarshalBinary()
}

func (x *vcount) Unshard(leader, helper []byte, n uint64) ([]uint64, error) {
	shares := make([]count.AggShare, 2)
	for i, b := range [][]byte{leader, helper} {
		shares[i] = x.v.AggregateInit()
		if err := shares[i].UnmarshalBinary(b); err != nil {
			return nil, errors.New("malformed aggregate share")
		}
	}
	r, err := x.v.Unshard(shares, uint(n))
	if err != nil {
		return nil, err
	}
	return []uint64{*r}, nil
}
