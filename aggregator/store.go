// Package aggregator is the two servers of a task: the leader, which takes
// reports from clients, and the helper, which checks them with the leader.
// Each holds one share of every report and never the other one.
package aggregator

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/apeirs/nymprio/task"
	"github.com/apeirs/nymprio/vdaf"
	"github.com/apeirs/nymprio/wire"
)

// Files in an aggregator directory.
const (
	ConfigFile = "aggregator.json" // role, Nym address, helper's HPKE private key
	TaskFile   = "task.json"       // the public task (give it to clients)
	VerifyFile = "verify.key"      // shared secret between the two aggregators
	StateFile  = "state.json"
	BundleFile = "helper-bundle.json" // made by the leader, handed to the helper privately
	HelperPub  = "helper.pub.json"    // made by the helper, handed to the leader
	NymHome    = "nym"
)

// Roles.
const (
	RoleLeader = "leader"
	RoleHelper = "helper"
)

// Config is an aggregator's own secret file.
type Config struct {
	Role    string `json:"role"`
	Address string `json:"address"`
	// HPKEPublic/HPKEPrivate: the helper's key for sealed client shares.
	HPKEPublic  []byte `json:"hpke_public,omitempty"`
	HPKEPrivate []byte `json:"hpke_private,omitempty"`
}

// HelperInfo is the helper's public half, for the leader's `task new`.
type HelperInfo struct {
	Address string `json:"address"`
	Key     []byte `json:"helper_key"`
}

// Bundle is what the helper needs to join a task: the task and the shared
// verify key. It is secret (the verify key).
type Bundle struct {
	Task      json.RawMessage `json:"task"`
	VerifyKey []byte          `json:"verify_key"`
}

// window is one batch window's running total.
type window struct {
	Share    []byte `json:"share,omitempty"` // aggregate share (VDAF encoding)
	Count    uint64 `json:"count"`
	Checksum []byte `json:"checksum"` // XOR of SHA-256(report id) over counted reports
	Rejected int    `json:"rejected,omitempty"`
	// Set once released: the request nonce and the answer, so a repeat of
	// the same request gets the same answer and any other request is refused.
	CollectNonce []byte            `json:"collect_nonce,omitempty"`
	Released     *wire.SealedShare `json:"released,omitempty"`
}

func (w *window) add(v vdaf.VDAF, out vdaf.Out, id []byte) error {
	s, err := v.AggUpdate(w.Share, out)
	if err != nil {
		return err
	}
	w.Share = s
	w.Count++
	h := sha256.Sum256(id)
	if len(w.Checksum) != len(h) {
		w.Checksum = make([]byte, len(h))
	}
	for i := range h {
		w.Checksum[i] ^= h[i]
	}
	return nil
}

func (w *window) checksum() []byte {
	if len(w.Checksum) == 0 {
		return make([]byte, sha256.Size)
	}
	return w.Checksum
}

// seal encrypts this window's aggregate share to the collector.
func (w *window) seal(t *task.Task, v vdaf.VDAF, start int64, role string) (*wire.SealedShare, error) {
	share := w.Share
	if share == nil {
		return nil, errors.New("empty window")
	}
	ss := &wire.SealedShare{Window: start, Count: w.Count, Checksum: w.checksum()}
	sealed, err := task.Seal(t.CollectorKey, task.InfoAggShare, task.AggAAD(t.ID, start, role, ss.Count, ss.Checksum), share)
	if err != nil {
		return nil, err
	}
	ss.Sealed = sealed
	return ss, nil
}

func idHex(id []byte) string { return hex.EncodeToString(id) }

// saveJSON writes v to path atomically (temp file, fsync, rename): a crash
// leaves either the old state or the new one, never half of each.
func saveJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Dir is an opened aggregator directory.
type Dir struct {
	Path   string
	Config Config
	Task   *task.Task
	VK     [32]byte
}

// OpenDir loads an aggregator directory that has joined a task.
func OpenDir(path string) (*Dir, error) {
	d := &Dir{Path: path}
	if err := task.ReadJSON(filepath.Join(path, ConfigFile), &d.Config); err != nil {
		return nil, fmt.Errorf("not an aggregator directory (run `nymprio init`): %w", err)
	}
	t, err := task.Load(filepath.Join(path, TaskFile))
	if err != nil {
		return nil, fmt.Errorf("no task in %s yet (leader: `nymprio task`, helper: `nymprio join`): %w", path, err)
	}
	d.Task = t
	vk, err := os.ReadFile(filepath.Join(path, VerifyFile))
	if err != nil {
		return nil, err
	}
	if len(vk) != 32 {
		return nil, errors.New("verify.key must be 32 bytes")
	}
	copy(d.VK[:], vk)
	want := t.Leader
	if d.Config.Role == RoleHelper {
		want = t.Helper
	} else if d.Config.Role != RoleLeader {
		return nil, fmt.Errorf("unknown role %q", d.Config.Role)
	}
	if d.Config.Address != want {
		return nil, fmt.Errorf("this %s's Nym address is not the task's %s address", d.Config.Role, d.Config.Role)
	}
	return d, nil
}

func isNotExist(err error) bool { return errors.Is(err, os.ErrNotExist) }

// Plural writes "1 report" or "n reports".
func Plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}
