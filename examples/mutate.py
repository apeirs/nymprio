#!/usr/bin/env python3
"""Break one guard at a time and check that the offline tests notice.

Run from the repository root: python3 examples/mutate.py
Each mutation must match its file exactly once. The file is restored after
every run, also on Ctrl-C. A run that times out counts as caught (the
mutations that remove deadlock fixes make the tests hang).
"""
import pathlib
import subprocess
import sys

M = [
    # leader <-> helper authentication
    ("helper refuses requests without the leader's MAC", "aggregator/helper.go",
     'if !task.CheckMAC(h.auth, "L>H"', 'if false && !task.CheckMAC(h.auth, "L>H"'),
    ("leader checks the helper's MAC", "aggregator/leader.go",
     'if !task.CheckMAC(l.auth, "H>L"', 'if false && !task.CheckMAC(l.auth, "H>L"'),
    ("MAC covers the direction (no reflection)", "task/keys.go",
     'fmt.Fprintf(m, "%s\\x00%s\\x00%s\\x00", dir, kind, req)', 'fmt.Fprintf(m, "%s\\x00%s\\x00", kind, req)'),
    # collector authorisation
    ("leader checks the collector's signature", "aggregator/leader.go",
     "if !ed25519.Verify(l.Task.CollectorSign", "if false && !ed25519.Verify(l.Task.CollectorSign"),
    ("helper checks the collector's signature", "aggregator/helper.go",
     "if !ed25519.Verify(h.Task.CollectorSign", "if false && !ed25519.Verify(h.Task.CollectorSign"),
    # windows and batch size
    ("leader waits for window end + grace", "aggregator/leader.go",
     "l.now().Before(ready)", "false"),
    ("helper waits for the window to end", "aggregator/helper.go",
     "if h.now().Before(h.Task.WindowEnd(c.Window)) {", "if false {"),
    ("leader refuses a future window", "aggregator/leader.go",
     "if time.Unix(r.Window, 0).After(now.Add(l.Skew)) {", "if time.Unix(r.Window, 0).After(now.Add(l.Skew)) && false {"),
    ("leader enforces min_batch", "aggregator/leader.go",
     "if w == nil || w.Count < uint64(l.Task.MinBatch) {", "if w == nil {"),
    ("helper enforces min_batch", "aggregator/helper.go",
     "if w == nil || w.Count < uint64(h.Task.MinBatch) {", "if w == nil {"),
    ("collector enforces min_batch", "client/client.go",
     "if l.Count < uint64(t.MinBatch) {", "if false {"),
    # each window released once
    ("leader releases a window once", "aggregator/leader.go",
     "\tif w != nil && w.Released != nil {\n\t\tcol := l.st.Collections[c.Window]", "\tif false {\n\t\tcol := l.st.Collections[c.Window]"),
    ("helper releases a window once (other nonce)", "aggregator/helper.go",
     "if bytes.Equal(w.CollectNonce, c.Nonce) {", "if true {"),
    ("leader refuses uploads into a released window", "aggregator/leader.go",
     "if w := l.st.Windows[r.Window]; w != nil && w.Released != nil {", "if false {"),
    ("helper refuses reports for a released window", "aggregator/helper.go",
     'if w != nil && w.Released != nil {\n\t\treturn nil, "window already released"', 'if false {\n\t\treturn nil, "window already released"'),
    ("leader ignores job answers for a released window", "aggregator/leader.go",
     'if p != nil && res.Reject == "" && w.Released == nil {', 'if p != nil && res.Reject == "" {'),
    # replays and duplicates
    ("leader tells a repeat from a reused id", "aggregator/leader.go",
     "if bytes.Equal(s.Digest, d) {", "if true {"),
    ("helper refuses a seen report id", "aggregator/helper.go",
     "if _, dup := h.st.Seen[key]; dup {", "if _, dup := h.st.Seen[key]; false && dup {"),
    ("helper refuses an id twice in one job", "aggregator/helper.go",
     "if !inJob[idHex(it.ID)] {", "if true {"),
    ("helper answers a resent job from its cache", "aggregator/helper.go",
     "\t\tif a.Job == job.ID {", "\t\tif false && a.Job == job.ID {"),
    # the two aggregators agree on the batch
    ("helper compares the leader's checksum", "aggregator/helper.go",
     "if w.Count != sr.Count || !bytes.Equal(w.checksum(), sr.Checksum) {", "if w.Count != sr.Count {"),
    ("leader compares the helper's count/checksum", "aggregator/leader.go",
     "if hs.Count != sr.Count || !bytes.Equal(hs.Checksum, sr.Checksum) {", "if false {"),
    ("collector compares the two shares", "client/client.go",
     "if l.Count != h.Count || !bytes.Equal(l.Checksum, h.Checksum) {", "if false && (l.Count != h.Count || !bytes.Equal(l.Checksum, h.Checksum)) {"),
    # proofs and share binding
    ("helper share is bound to its report (AAD)", "task/keys.go",
     "\tb = binary.BigEndian.AppendUint64(b, uint64(window))\n\treturn append(b, public...)", "\treturn append(b, public...)"),
    ("leader runs the proof check itself", "aggregator/leader.go",
     "msg, err := l.V.Decide(lps, hps)\n\tif err != nil {", "msg, err := l.V.Decide(lps, hps)\n\tif err != nil && false {"),
    ("helper runs the proof check", "aggregator/helper.go",
     "msg, err := h.V.Decide(it.LeaderPS, hps)\n\tif err != nil {", "msg, err := h.V.Decide(it.LeaderPS, hps)\n\tif err != nil && false {"),
    # the bugs fixed during the build
    ("Serve cancels before it waits (bug 3)", "aggregator/leader.go",
     "defer func() { cancel(); wg.Wait() }()", "defer func() { wg.Wait(); cancel() }()"),
    ("rpc: an answer that came before the end wins (bug 1)", "rpc/rpc.go",
     "\t\t\tselect { // an answer that arrived just before the end wins", "\t\t\tch = nil\n\t\t\tselect { // an answer that arrived just before the end wins"),
    ("rpc: a full queue never blocks the reader (bug 2)", "rpc/rpc.go",
     '\t\t\tselect {\n\t\t\tcase m.Requests <- Incoming{req, msg.SenderTag}:\n\t\t\tdefault:\n\t\t\t\tm.Log(fmt.Sprintf("busy: dropped a %s request (the sender will retry)", req.Type))\n\t\t\t}',
     "\t\t\tm.Requests <- Incoming{req, msg.SenderTag}"),
    ("one serve per directory (bug 5)", "aggregator/lock_unix.go",
     "if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {", "if err := error(nil); err != nil {"),
]


def run():
    try:
        p = subprocess.run(["nice", "-n", "19", "go", "test", "-count=1", "-p", "2", "-timeout", "90s", "./..."],
                           capture_output=True, text=True, timeout=240)
    except subprocess.TimeoutExpired:
        return "caught (hang)", ""
    if p.returncode == 0:
        return "SURVIVED", ""
    failed = [l.split()[2] for l in p.stdout.splitlines() if l.startswith("--- FAIL")]
    if "[build failed]" in p.stdout or "build failed" in p.stderr:
        return "BUILD FAILED", (p.stdout + p.stderr)[-400:]
    if "panic: test timed out" in p.stdout:
        return "caught (timeout)", ",".join(failed)
    return "caught", ",".join(sorted(set(failed)))


def main():
    only = sys.argv[1:]
    caught = 0
    todo = [m for m in M if not only or any(o in m[0] for o in only)]
    for name, path, old, new in todo:
        f = pathlib.Path(path)
        src = f.read_text()
        if src.count(old) != 1:
            print(f"{name}: pattern matches {src.count(old)} times in {path}")
            sys.exit(2)
        try:
            f.write_text(src.replace(old, new))
            verdict, detail = run()
        finally:
            f.write_text(src)
        caught += verdict.startswith("caught")
        print(f"{verdict:17} {name}  [{detail}]", flush=True)
    print(f"\n{caught}/{len(todo)} mutations caught")
    sys.exit(0 if caught == len(todo) else 1)


if __name__ == "__main__":
    main()
