// Command nymprio collects private aggregate statistics over the Nym mixnet.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], realEnv())
	stop()
	os.Exit(code)
}
