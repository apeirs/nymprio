// Package nym runs Nym's official native client (nym-client) and talks to it
// over its local websocket.
//
// nymprio does not reimplement the mixnet. nym-client builds the Sphinx
// packets, sends cover traffic, adds the Poisson delays, keeps the gateway
// connection and handles reply SURBs; nymprio only asks it to send and
// receive messages. No exit gateway is involved: aggregators and clients are
// both Nym clients, and their messages never leave the mixnet.
package nym

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// EnvBinary names the variable that can point at nym-client.
const EnvBinary = "NYMPRIO_NYM_CLIENT"

var ansi = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// FindBinary locates nym-client: explicit path, $NYMPRIO_NYM_CLIENT, then $PATH.
func FindBinary(explicit string) (string, error) {
	cands := []string{explicit, os.Getenv(EnvBinary)}
	if p, err := exec.LookPath("nym-client"); err == nil {
		cands = append(cands, p)
	}
	for _, c := range cands {
		if c == "" {
			continue
		}
		if st, err := os.Stat(c); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return c, nil
		}
	}
	return "", errors.New("nym-client not found. Download it from https://github.com/nymtech/nym/releases " +
		"(nym-binaries-*), check its sha256 against the release's hashes.json, chmod +x it, then pass " +
		"--nym-client PATH or set " + EnvBinary)
}

// Options for starting a client.
type Options struct {
	Binary string
	// Home is the client's private state directory (its $HOME). Empty means
	// a new throwaway identity in a fresh temporary directory, deleted on
	// Close. An aggregator passes a fixed directory so its Nym address
	// stays the same across restarts.
	Home string
	// TempBase is where throwaway identities are made ("" = os.TempDir()).
	TempBase string
	// Gateway pins an entry gateway (identity key); empty lets nym-client pick.
	Gateway string
	// Log, if set, gets progress lines.
	Log func(string)
}

// ID is the client id inside Home.
const ID = "nymprio"

// Client is a running nym-client with an open websocket.
type Client struct {
	*WS
	Startup time.Duration

	home      string
	ephemeral bool
	cmd       *exec.Cmd
	done      chan struct{}
	once      sync.Once
}

func freePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func configPath(home string) string {
	return filepath.Join(home, ".nym", "clients", ID, "config", "config.toml")
}

var reAddrInit = regexp.MustCompile(`Address of this client:\s*(\S+)`)

// Init creates the client identity in home (if there is none yet) and
// returns its Nym address. It does not start the client.
func Init(ctx context.Context, o Options) (string, error) {
	if o.Home == "" {
		return "", errors.New("Init needs a home directory")
	}
	if err := os.MkdirAll(o.Home, 0o700); err != nil {
		return "", err
	}
	if _, err := os.Stat(configPath(o.Home)); err == nil {
		return "", fmt.Errorf("%s already holds a Nym client identity", o.Home)
	}
	port, err := freePort()
	if err != nil {
		return "", err
	}
	args := []string{"init", "--id", ID, "--port", strconv.Itoa(port)}
	if o.Gateway != "" {
		args = append(args, "--gateway", o.Gateway)
	}
	cmd := exec.CommandContext(ctx, o.Binary, args...)
	cmd.Env = childEnv(o.Home)
	out, err := cmd.CombinedOutput()
	text := ansi.ReplaceAllString(string(out), "")
	if err != nil {
		return "", fmt.Errorf("nym-client init: %v\n%s", err, tail(text, 1500))
	}
	if err := patchConfig(o.Home); err != nil {
		return "", err
	}
	m := reAddrInit.FindStringSubmatch(text)
	if m == nil {
		return "", fmt.Errorf("nym-client init printed no address:\n%s", tail(text, 1500))
	}
	return m[1], nil
}

func patchConfig(home string) error {
	p := configPath(home)
	b, err := os.ReadFile(p)
	if err != nil {
		return fmt.Errorf("nym-client config: %w", err)
	}
	if changed, patched := PatchConfigText(string(b)); changed {
		return os.WriteFile(p, []byte(patched), 0o600)
	}
	return nil
}

// Start runs a client (making a throwaway identity first when o.Home is
// empty), waits until it is connected to its gateway and opens the
// websocket.
func Start(ctx context.Context, o Options) (*Client, error) {
	t0 := time.Now()
	c := &Client{home: o.Home, done: make(chan struct{})}
	fail := func(err error) (*Client, error) {
		c.Close()
		return nil, err
	}
	if c.home == "" {
		dir, err := os.MkdirTemp(o.TempBase, "nymprio-id-")
		if err != nil {
			return nil, err
		}
		c.home, c.ephemeral = dir, true
		if _, err := Init(ctx, Options{Binary: o.Binary, Home: dir, Gateway: o.Gateway}); err != nil {
			return fail(err)
		}
	} else if _, err := os.Stat(configPath(c.home)); err != nil {
		return nil, fmt.Errorf("no Nym client identity in %s (run `nymprio init` first)", c.home)
	} else if err := patchConfig(c.home); err != nil {
		return nil, err
	}
	port, err := freePort()
	if err != nil {
		return fail(err)
	}
	logPath := filepath.Join(c.home, "nym-client.log")
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fail(err)
	}
	c.cmd = exec.Command(o.Binary, "run", "--id", ID, "--port", strconv.Itoa(port), "--host", "127.0.0.1")
	c.cmd.Env = childEnv(c.home)
	c.cmd.Stdout, c.cmd.Stderr = logf, logf
	c.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
	if err := c.cmd.Start(); err != nil {
		logf.Close()
		return fail(err)
	}
	logf.Close()
	exited := make(chan struct{})
	go func() { _ = c.cmd.Wait(); close(exited); close(c.done) }()
	for {
		b, _ := os.ReadFile(logPath)
		if strings.Contains(string(b), "Client startup finished") {
			break
		}
		select {
		case <-exited:
			b, _ = os.ReadFile(logPath)
			return fail(fmt.Errorf("nym-client exited during startup:\n%s", tail(ansi.ReplaceAllString(string(b), ""), 1500)))
		case <-ctx.Done():
			return fail(fmt.Errorf("nym-client not ready: %w", ctx.Err()))
		case <-time.After(200 * time.Millisecond):
		}
	}
	ws, err := DialWS(ctx, "ws://"+net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return fail(err)
	}
	c.WS = ws
	c.Startup = time.Since(t0)
	return c, nil
}

// childEnv gives nym-client its own $HOME (the release binary keeps state in
// $HOME/.nym and ignores $NYM_HOME) and drops proxy variables.
func childEnv(home string) []string {
	var out []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(k) {
		case "HOME", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY":
			continue
		}
		out = append(out, kv)
	}
	return append(out, "HOME="+home)
}

// Close shuts the websocket, stops the client and, for a throwaway identity,
// deletes its keys and state.
func (c *Client) Close() error {
	c.once.Do(func() {
		if c.WS != nil {
			c.WS.Close()
		}
		if c.cmd != nil && c.cmd.Process != nil {
			_ = syscall.Kill(-c.cmd.Process.Pid, syscall.SIGTERM)
			select {
			case <-c.done:
			case <-time.After(5 * time.Second):
				_ = syscall.Kill(-c.cmd.Process.Pid, syscall.SIGKILL)
				<-c.done
			}
		}
		if c.ephemeral && c.home != "" {
			_ = os.RemoveAll(c.home)
		}
	})
	return nil
}

// Home is the client's state directory.
func (c *Client) Home() string { return c.home }

var (
	reCredReq = regexp.MustCompile(`(?m)^credential_requests_database\s*=`)
	reCredDB  = regexp.MustCompile(`(?m)^credentials_database = '(.*)/credentials_database\.db'\s*$`)
)

// PatchConfigText works around nym-client 1.1.86 (v2026.19) writing a config
// it can't read: the template omits credential_requests_database while the
// loader requires it, so `run` fails right after `init` with
// "missing field `credential_requests_database`". Adds the default path.
func PatchConfigText(text string) (bool, string) {
	if reCredReq.MatchString(text) {
		return false, text
	}
	loc := reCredDB.FindStringSubmatchIndex(text)
	if loc == nil {
		return false, text
	}
	dir := text[loc[2]:loc[3]]
	line := "\ncredential_requests_database = '" + dir + "/credential_requests.db'"
	return true, text[:loc[1]] + line + text[loc[1]:]
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}
