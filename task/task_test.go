package task

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apeirs/nymprio/vdaf"
)

var t0 = time.Date(2026, 11, 13, 10, 0, 0, 0, time.UTC)

func sample(t *testing.T) *Task {
	t.Helper()
	k, err := NewCollectorKeys()
	if err != nil {
		t.Fatal(err)
	}
	hp, _, err := NewHPKEKey()
	if err != nil {
		t.Fatal(err)
	}
	p := k.Public()
	return &Task{V: Version, ID: NewID(), Title: "t", Measurement: vdaf.Spec{Kind: vdaf.Count}, Leader: "L.L@G", Helper: "H.H@G",
		HelperKey: hp, CollectorKey: p.Key, CollectorSign: p.Sign, WindowSeconds: 3600, MinBatch: 10, Start: t0, End: t0.Add(5 * time.Hour)}
}

func TestValidate(t *testing.T) {
	if err := sample(t).Validate(); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(*Task){
		"version":     func(x *Task) { x.V = 2 },
		"id":          func(x *Task) { x.ID = strings.ToUpper(x.ID) },
		"same aggs":   func(x *Task) { x.Helper = x.Leader },
		"no helper":   func(x *Task) { x.Helper = "" },
		"helper key":  func(x *Task) { x.HelperKey = x.HelperKey[:31] },
		"sign key":    func(x *Task) { x.CollectorSign = nil },
		"window":      func(x *Task) { x.WindowSeconds = 59 },
		"min batch 1": func(x *Task) { x.MinBatch = 1 },
		"end":         func(x *Task) { x.End = x.Start },
		"measurement": func(x *Task) { x.Measurement = vdaf.Spec{Kind: vdaf.Sum} },
	} {
		x := sample(t)
		f(x)
		if x.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestWindows(t *testing.T) {
	x := sample(t)
	x.End = t0.Add(150 * time.Minute) // last window is cut short
	for _, c := range []struct {
		at   time.Duration
		want int64
		ok   bool
	}{{0, 0, true}, {59 * time.Minute, 0, true}, {60 * time.Minute, 3600, true}, {149 * time.Minute, 7200, true},
		{150 * time.Minute, 0, false}, {-time.Second, 0, false}} {
		w, ok := x.WindowStart(t0.Add(c.at))
		if ok != c.ok || (ok && w != t0.Unix()+c.want) {
			t.Errorf("at +%s: %d %v", c.at, w-t0.Unix(), ok)
		}
	}
	if !x.ValidWindow(t0.Unix()+3600) || x.ValidWindow(t0.Unix()+60) || x.ValidWindow(t0.Unix()-3600) || x.ValidWindow(t0.Unix()+3*3600) {
		t.Error("ValidWindow")
	}
	if !x.WindowEnd(t0.Unix() + 7200).Equal(x.End) {
		t.Error("last window should end at the task end")
	}
}

func TestParseAndFingerprint(t *testing.T) {
	x := sample(t)
	b, _ := json.Marshal(x)
	y, err := Parse(b)
	if err != nil || y.Fingerprint() != x.Fingerprint() {
		t.Fatalf("round trip: %v", err)
	}
	y.MinBatch = 11
	if y.Fingerprint() == x.Fingerprint() {
		t.Fatal("fingerprint ignores min_batch")
	}
	if _, err := Parse(bytes.Replace(b, []byte(`"title"`), []byte(`"titel"`), 1)); err == nil {
		t.Fatal("unknown field accepted")
	}
	p := filepath.Join(t.TempDir(), "task.json")
	if err := x.Write(p); err != nil {
		t.Fatal(err)
	}
	z, err := Load(p)
	if err != nil || z.ID != x.ID {
		t.Fatal(err)
	}
}

func TestHPKEBinding(t *testing.T) {
	pub, priv, _ := NewHPKEKey()
	aad := ReportAAD("task", []byte("0123456789abcdef"), 100, []byte("pub"))
	ct, err := Seal(pub, InfoHelperShare, aad, []byte("share"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := Open(priv, InfoHelperShare, aad, ct); err != nil || string(pt) != "share" {
		t.Fatal("open", err)
	}
	if _, err := Open(priv, InfoAggShare, aad, ct); err == nil {
		t.Fatal("opened under another purpose")
	}
	for _, other := range [][]byte{
		ReportAAD("task2", []byte("0123456789abcdef"), 100, []byte("pub")),
		ReportAAD("task", []byte("0123456789abcdeg"), 100, []byte("pub")),
		ReportAAD("task", []byte("0123456789abcdef"), 101, []byte("pub")),
		ReportAAD("task", []byte("0123456789abcdef"), 100, []byte("puc")),
	} {
		if _, err := Open(priv, InfoHelperShare, other, ct); err == nil {
			t.Fatal("opened for another report")
		}
	}
	_, priv2, _ := NewHPKEKey()
	if _, err := Open(priv2, InfoHelperShare, aad, ct); err == nil {
		t.Fatal("opened with another key")
	}
	if _, err := Open(priv, InfoHelperShare, aad, ct[:10]); err == nil {
		t.Fatal("short ciphertext")
	}
	a := AggAAD("t", 1, "leader", 5, make([]byte, 32))
	for _, b := range [][]byte{AggAAD("t", 1, "helper", 5, make([]byte, 32)), AggAAD("t", 1, "leader", 6, make([]byte, 32)), AggAAD("t", 2, "leader", 5, make([]byte, 32))} {
		if bytes.Equal(a, b) {
			t.Fatal("aggregate AAD collides")
		}
	}
}

func TestMACAndCollectorKeys(t *testing.T) {
	k := AuthKey(bytes.Repeat([]byte{1}, 32), "task")
	if bytes.Equal(k, AuthKey(bytes.Repeat([]byte{1}, 32), "task2")) || bytes.Equal(k, AuthKey(bytes.Repeat([]byte{2}, 32), "task")) {
		t.Fatal("auth key not bound to task and verify key")
	}
	m := MAC(k, "L>H", "aggregate", "r1", []byte("body"))
	if !CheckMAC(k, "L>H", "aggregate", "r1", []byte("body"), m) {
		t.Fatal("valid MAC refused")
	}
	for _, c := range [][4]string{{"H>L", "aggregate", "r1", "body"}, {"L>H", "agg_share", "r1", "body"}, {"L>H", "aggregate", "r2", "body"}, {"L>H", "aggregate", "r1", "bodx"}} {
		if CheckMAC(k, c[0], c[1], c[2], []byte(c[3]), m) {
			t.Fatalf("MAC accepted for %v", c)
		}
	}
	ck, _ := NewCollectorKeys()
	p := filepath.Join(t.TempDir(), "c.json")
	if err := WriteSecret(p, ck); err != nil {
		t.Fatal(err)
	}
	if err := WriteSecret(p, ck); err == nil {
		t.Fatal("secret file overwritten")
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Fatal("secret file mode", fi.Mode())
	}
	back, err := LoadCollectorKeys(p)
	if err != nil || !bytes.Equal(back.Public().Sign, ck.Public().Sign) {
		t.Fatal(err)
	}
	if m := CollectMessage("t", 1, []byte("n")); bytes.Equal(m, CollectMessage("t", 2, []byte("n"))) {
		t.Fatal("collect message ignores the window")
	}
}

// The task from the live run in examples/ still loads, with the fingerprint
// its logs show.
func TestLiveExampleTask(t *testing.T) {
	x, err := Load(filepath.Join("..", "examples", "live-task.json"))
	if err != nil {
		t.Fatal(err)
	}
	if fp := x.Fingerprint(); fp != "f510-f170-af20-af00-6e76" {
		t.Fatalf("fingerprint %s", fp)
	}
	if _, err := x.VDAF(); err != nil {
		t.Fatal(err)
	}
}
