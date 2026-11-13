package nym

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// The test binary doubles as a fake nym-client when FAKE_NYM_CLIENT is set:
// `init` writes a config shaped like nym-client 1.1.86's (without the
// credential_requests_database line) and prints an address; `run` refuses
// that config like the real one does, else serves the websocket API, with a
// one-node "mixnet" that delivers messages sent to its own address.
func TestMain(m *testing.M) {
	if os.Getenv("FAKE_NYM_CLIENT") == "1" {
		os.Exit(fakeNymClient(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func flagVal(args []string, name string) string {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func fakeNymClient(args []string) int {
	home := os.Getenv("HOME")
	rec := os.Getenv("REC")
	cfgDir := filepath.Join(home, ".nym", "clients", flagVal(args, "--id"), "config")
	cfg := filepath.Join(cfgDir, "config.toml")
	addrFile := filepath.Join(home, "fake-address")
	switch args[0] {
	case "init":
		os.MkdirAll(cfgDir, 0o700)
		data := filepath.Join(home, ".nym", "clients", flagVal(args, "--id"), "data")
		os.WriteFile(cfg, []byte("[storage_paths]\nkeys_dir = 'x'\ncredentials_database = '"+data+"/credentials_database.db'\nreply_surb_database = 'y'\n"), 0o600)
		addr := fmt.Sprintf("Fake%d.Enc@Gw", time.Now().UnixNano())
		os.WriteFile(addrFile, []byte(addr), 0o600)
		os.WriteFile(filepath.Join(rec, "init-env"), []byte(strings.Join(os.Environ(), "\n")), 0o600)
		fmt.Printf("\x1b[32mAddress of this client: %s\x1b[0m\n", addr)
		return 0
	case "run":
		b, _ := os.ReadFile(cfg)
		if !strings.Contains(string(b), "credential_requests_database") {
			fmt.Println("Error: missing field `credential_requests_database`")
			return 1
		}
		if os.Getenv("FAKE_MODE") == "crash" {
			fmt.Println("gateway handshake failed: fake crash")
			return 1
		}
		os.WriteFile(filepath.Join(rec, "pid"), []byte(strconv.Itoa(os.Getpid())), 0o600)
		ab, _ := os.ReadFile(addrFile)
		addr := string(ab)
		ln, err := net.Listen("tcp", flagVal(args, "--host")+":"+flagVal(args, "--port"))
		if err != nil {
			fmt.Println(err)
			return 1
		}
		fmt.Println("Client startup finished!")
		fmt.Println("The address of this client is: " + addr)
		http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			c.SetReadLimit(MaxMessage + 64<<10)
			ctx := context.Background()
			send := func(v any) { b, _ := json.Marshal(v); c.Write(ctx, websocket.MessageText, b) }
			n := 0
			for {
				_, b, err := c.Read(ctx)
				if err != nil {
					return
				}
				var m map[string]any
				json.Unmarshal(b, &m)
				switch m["type"] {
				case "selfAddress":
					send(map[string]any{"type": "selfAddress", "address": addr})
				case "sendAnonymous":
					if m["recipient"] == addr {
						// Like nym-client: without reply SURBs the recipient
						// gets no sender tag and can't answer.
						var tag any
						if s, _ := m["replySurbs"].(float64); s > 0 {
							n++
							tag = fmt.Sprintf("tag%d", n)
						}
						send(map[string]any{"type": "received", "message": m["message"], "senderTag": tag})
					}
				case "reply":
					if m["senderTag"] == "tag-none" {
						send(map[string]any{"type": "error", "message": "no reply SURBs left"})
						continue
					}
					send(map[string]any{"type": "received", "message": m["message"], "senderTag": nil})
				case "garbage":
					c.Write(ctx, websocket.MessageText, []byte("not json"))
				}
			}
		}))
		return 0
	}
	return 2
}

func fakeEnv(t *testing.T) (bin, rec string) {
	t.Helper()
	rec = t.TempDir()
	t.Setenv("FAKE_NYM_CLIENT", "1")
	t.Setenv("REC", rec)
	t.Setenv("HTTPS_PROXY", "http://should-not-pass:3128")
	// A decoy $HOME: a child that inherited it would write into it.
	decoy := t.TempDir()
	t.Setenv("HOME", decoy)
	t.Cleanup(func() {
		if ents, _ := os.ReadDir(decoy); len(ents) > 0 {
			t.Errorf("the client wrote into the caller's HOME: %v", ents)
		}
	})
	return os.Args[0], rec
}

func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

func TestThrowawayClientLifecycle(t *testing.T) {
	bin, rec := fakeEnv(t)
	base := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := Start(ctx, Options{Binary: bin, TempBase: base})
	if err != nil {
		t.Fatal(err)
	}
	home := c.Home()
	if !strings.HasPrefix(home, base) || !strings.Contains(home, "nymprio-id-") {
		t.Fatalf("home %q", home)
	}
	if st, _ := os.Stat(home); st.Mode().Perm() != 0o700 {
		t.Errorf("home mode %v", st.Mode().Perm())
	}
	env, _ := os.ReadFile(filepath.Join(rec, "init-env"))
	if !strings.Contains(string(env)+"\n", "HOME="+home+"\n") || strings.Contains(string(env), "should-not-pass") {
		t.Errorf("child env: HOME/proxy wrong")
	}
	if !strings.HasPrefix(c.Address(), "Fake") {
		t.Fatalf("address %q", c.Address())
	}
	if st, _ := os.Stat(filepath.Join(home, "nym-client.log")); st.Mode().Perm() != 0o600 {
		t.Errorf("log mode %v", st.Mode().Perm())
	}

	// A message to ourselves comes back with a sender tag; a reply through
	// it comes back without one.
	if err := c.SendAnonymous(ctx, c.Address(), []byte(`hello "nym" ✓`), 3); err != nil {
		t.Fatal(err)
	}
	m, err := c.Recv(ctx)
	if err != nil || string(m.Data) != `hello "nym" ✓` || m.SenderTag == "" {
		t.Fatalf("%v %+v", err, m)
	}
	c.Reply(ctx, m.SenderTag, []byte("answer"))
	m, err = c.Recv(ctx)
	if err != nil || string(m.Data) != "answer" || m.SenderTag != "" {
		t.Fatalf("%v %+v", err, m)
	}
	// nym-client's own error reports arrive as Message.Err, and the
	// connection keeps working.
	c.Reply(ctx, "tag-none", []byte("x"))
	m, _ = c.Recv(ctx)
	if m.Err == nil || !strings.Contains(m.Err.Msg, "SURBs") {
		t.Fatalf("%+v", m)
	}
	if err := c.SendAnonymous(ctx, c.Address(), []byte("x"), 0); err == nil {
		t.Fatal("send without SURBs allowed")
	}
	if err := c.Reply(ctx, "", []byte("x")); err == nil {
		t.Fatal("reply without tag allowed")
	}

	pb, _ := os.ReadFile(filepath.Join(rec, "pid"))
	pid, _ := strconv.Atoi(string(pb))
	if !alive(pid) {
		t.Fatal("client not running")
	}
	c.Close()
	c.Close() // twice is fine
	time.Sleep(100 * time.Millisecond)
	if alive(pid) {
		t.Fatal("client still running after Close")
	}
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Fatal("throwaway identity not deleted")
	}
	if _, err := c.Recv(ctx); err == nil {
		t.Fatal("Recv after Close")
	}
}

func TestPersistentIdentity(t *testing.T) {
	bin, _ := fakeEnv(t)
	home := filepath.Join(t.TempDir(), "org")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := Start(ctx, Options{Binary: bin, Home: home}); err == nil {
		t.Fatal("started without an identity")
	}
	addr, err := Init(ctx, Options{Binary: bin, Home: home})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Init(ctx, Options{Binary: bin, Home: home}); err == nil {
		t.Fatal("Init over an existing identity")
	}
	for i := 0; i < 2; i++ {
		c, err := Start(ctx, Options{Binary: bin, Home: home})
		if err != nil {
			t.Fatal(err)
		}
		if c.Address() != addr {
			t.Fatalf("address changed: %s vs %s", c.Address(), addr)
		}
		c.Close()
		if _, err := os.Stat(configPath(home)); err != nil {
			t.Fatal("persistent identity deleted on Close")
		}
	}
}

func TestStartupFailureCleansUp(t *testing.T) {
	bin, _ := fakeEnv(t)
	t.Setenv("FAKE_MODE", "crash")
	base := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := Start(ctx, Options{Binary: bin, TempBase: base})
	if err == nil || !strings.Contains(err.Error(), "fake crash") {
		t.Fatalf("err %v", err)
	}
	if ents, _ := os.ReadDir(base); len(ents) != 0 {
		t.Fatalf("left behind %v", ents)
	}
}

const realConfig = `[storage_paths]
keys_dir = '/h/.nym/clients/x/data'
credentials_database = '/h/.nym/clients/x/data/credentials_database.db'
reply_surb_database = '/h/.nym/clients/x/data/persistent_reply_store.sqlite'
`

func TestPatchConfigText(t *testing.T) {
	ch, out := PatchConfigText(realConfig)
	if !ch || !strings.Contains(out, "credential_requests_database = '/h/.nym/clients/x/data/credential_requests.db'\nreply_surb") {
		t.Fatalf("%v\n%s", ch, out)
	}
	if ch2, out2 := PatchConfigText(out); ch2 || out2 != out {
		t.Fatal("patch not idempotent")
	}
	if ch3, _ := PatchConfigText("nothing here"); ch3 {
		t.Fatal("patched an unknown config")
	}
}

func TestFindBinary(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "nc")
	os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o755)
	noexec := filepath.Join(dir, "plain")
	os.WriteFile(noexec, []byte("x"), 0o644)
	t.Setenv("PATH", t.TempDir())
	t.Setenv(EnvBinary, "")
	if got, err := FindBinary(exe); err != nil || got != exe {
		t.Fatal(got, err)
	}
	if _, err := FindBinary(noexec); err == nil {
		t.Fatal("non-executable accepted")
	}
	t.Setenv(EnvBinary, exe)
	if got, _ := FindBinary(""); got != exe {
		t.Fatal("env not used")
	}
}
