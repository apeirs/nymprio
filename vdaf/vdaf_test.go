package vdaf

import (
	"crypto/rand"
	"errors"
	"reflect"
	"testing"
)

func rnd(n int) []byte { b := make([]byte, n); rand.Read(b); return b }

// run takes measurements through both aggregators and returns the total.
func run(t *testing.T, v VDAF, ms []uint64) []uint64 {
	t.Helper()
	var vk [32]byte
	copy(vk[:], rnd(32))
	var la, ha []byte
	for _, m := range ms {
		var n [16]byte
		copy(n[:], rnd(16))
		pub, l, h, err := v.Shard(m, &n, rnd(v.RandSize()))
		if err != nil {
			t.Fatal(err)
		}
		ls, lps, err := v.PrepInit(&vk, &n, 0, pub, l)
		if err != nil {
			t.Fatal(err)
		}
		hs, hps, err := v.PrepInit(&vk, &n, 1, pub, h)
		if err != nil {
			t.Fatal(err)
		}
		msg, err := v.Decide(lps, hps)
		if err != nil {
			t.Fatal(err)
		}
		lo, err := v.Next(ls, msg)
		if err != nil {
			t.Fatal(err)
		}
		ho, err := v.Next(hs, msg)
		if err != nil {
			t.Fatal(err)
		}
		if la, err = v.AggUpdate(la, lo); err != nil {
			t.Fatal(err)
		}
		if ha, err = v.AggUpdate(ha, ho); err != nil {
			t.Fatal(err)
		}
	}
	got, err := v.Unshard(la, ha, uint64(len(ms)))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestKinds(t *testing.T) {
	cases := []struct {
		spec Spec
		ms   []uint64
		want []uint64
	}{
		{Spec{Kind: Count}, []uint64{1, 0, 1, 1}, []uint64{3}},
		{Spec{Kind: Sum, Max: 100}, []uint64{7, 100, 0, 13}, []uint64{120}},
		{Spec{Kind: Histogram, Buckets: []string{"a", "b", "c"}}, []uint64{0, 2, 2, 1, 2}, []uint64{1, 1, 3}},
	}
	for _, c := range cases {
		v, err := New(c.spec, "task")
		if err != nil {
			t.Fatal(err)
		}
		if got := run(t, v, c.ms); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v want %v", c.spec.Kind, got, c.want)
		}
	}
}

func TestOutOfRangeRefusedAtShard(t *testing.T) {
	for _, c := range []struct {
		spec Spec
		m    uint64
	}{
		{Spec{Kind: Count}, 2},
		{Spec{Kind: Sum, Max: 10}, 11},
		{Spec{Kind: Histogram, Buckets: []string{"a", "b"}}, 2},
	} {
		v, _ := New(c.spec, "t")
		var n [16]byte
		if _, _, _, err := v.Shard(c.m, &n, rnd(v.RandSize())); err == nil {
			t.Errorf("%s accepted %d", c.spec.Kind, c.m)
		}
	}
}

// A share changed in transit (or a cheating client's share) fails the
// proof: Decide refuses, so neither aggregator counts it.
func TestTamperedShareFailsProof(t *testing.T) {
	for _, spec := range []Spec{{Kind: Count}, {Kind: Sum, Max: 50}, {Kind: Histogram, Buckets: []string{"x", "y", "z", "w"}}} {
		v, _ := New(spec, "t")
		var vk [32]byte
		copy(vk[:], rnd(32))
		var n [16]byte
		copy(n[:], rnd(16))
		pub, l, h, err := v.Shard(1, &n, rnd(v.RandSize()))
		if err != nil {
			t.Fatal(err)
		}
		l[3] ^= 1 // a measurement-share field element
		_, lps, err := v.PrepInit(&vk, &n, 0, pub, l)
		if err != nil {
			continue // refused even earlier: fine
		}
		_, hps, err := v.PrepInit(&vk, &n, 1, pub, h)
		if err != nil {
			continue
		}
		if _, err := v.Decide(lps, hps); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: tampered share passed Decide (%v)", spec.Kind, err)
		}
	}
}

// Shares are bound to the task: a report made for one task fails the proof
// in another with the same shape.
func TestSharesBoundToTask(t *testing.T) {
	a, _ := New(Spec{Kind: Sum, Max: 9}, "task-a")
	b, _ := New(Spec{Kind: Sum, Max: 9}, "task-b")
	var vk [32]byte
	var n [16]byte
	pub, l, h, _ := a.Shard(4, &n, rnd(a.RandSize()))
	_, lps, err1 := b.PrepInit(&vk, &n, 0, pub, l)
	_, hps, err2 := b.PrepInit(&vk, &n, 1, pub, h)
	if err1 == nil && err2 == nil {
		if _, err := b.Decide(lps, hps); err == nil {
			t.Fatal("a task-a report verified under task-b")
		}
	}
}

func TestParse(t *testing.T) {
	h := Spec{Kind: Histogram, Buckets: []string{"Mixnet", "Fast"}}
	for in, want := range map[string]uint64{"mixnet": 0, "Fast": 1} {
		if got, err := Parse(h, in); err != nil || got != want {
			t.Errorf("Parse(%q) = %d, %v", in, got, err)
		}
	}
	if _, err := Parse(h, "1"); err == nil {
		t.Error("a bucket number is not a bucket name")
	}
	if _, err := Parse(Spec{Kind: Sum, Max: 5}, "6"); err == nil {
		t.Error("sum above max accepted")
	}
	if v, err := Parse(Spec{Kind: Count}, " YES "); err != nil || v != 1 {
		t.Error("count yes")
	}
	if _, err := New(Spec{Kind: Histogram, Buckets: []string{"a", "a"}}, "t"); err == nil {
		t.Error("duplicate buckets accepted")
	}
}
