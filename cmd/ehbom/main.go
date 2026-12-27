// ehbom is the standalone CLI for offline SBOM validation and repair.
package main

import (
	"context"
	"io"
	"os"
	"os/signal"

	"github.com/embedharbor/ehbom/internal/cli"
)

// A terminal read can stay blocked after SIGINT even when the engine has
// cancelled its context. Only the standalone process owns stdin. On interrupt
// it exits without waiting for a newline or handing a partial reply to fix.
type promptInput struct{ ctx context.Context }

func (in promptInput) Read(p []byte) (int, error) {
	type answer struct {
		data []byte
		err  error
	}
	done := make(chan answer, 1)
	go func(size int) {
		data := make([]byte, size)
		n, err := os.Stdin.Read(data)
		done <- answer{data[:n], err}
	}(len(p))
	select {
	case <-in.ctx.Done():
		return 0, in.ctx.Err()
	case a := <-done:
		return copy(p, a.data), a.err
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	var input io.Reader = os.Stdin
	if len(os.Args) > 1 && os.Args[1] == "fix" {
		input = promptInput{ctx}
	}
	code := cli.Run(ctx, os.Args[1:], input, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
