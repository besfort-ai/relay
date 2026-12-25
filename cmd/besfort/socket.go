// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"sync/atomic"
	"syscall"
	"time"
)

// wsaRefused is what Windows says for "connection refused". syscall.ECONNREFUSED is another number there.
const wsaRefused = syscall.Errno(10061)

var errUsage = errors.New("wrong arguments")

// mcpArgs reads what stands behind mcp. Without --socket the path is empty.
func mcpArgs(args []string, stderr io.Writer) (socket string, err error) {
	flags := flag.NewFlagSet("mcp", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // one message for every mistake
	flags.StringVar(&socket, "socket", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 || len(args) > 0 && socket == "" {
		fmt.Fprintln(stderr, "error: besfort mcp takes nothing but --socket PATH behind it, so nothing was done. --config belongs before the command: besfort --config FILE mcp")
		return "", errUsage
	}
	return socket, nil
}

// cmdSocket stands between an AI client and a relay that runs under another user. It only hands the
// messages on. It reads no config and no key, because whoever starts it could read them too.
func cmdSocket(ctx context.Context, path string, stdin io.Reader, stdout io.Writer) error {
	c, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "unix", path)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, wsaRefused),
		errors.Is(err, syscall.ENOTSOCK): // macOS says the last one for a file that is no socket
		return fmt.Errorf("no relay listens at %s. Is its socket on? systemctl status besfort-mcp.socket", path)
	case errors.Is(err, fs.ErrPermission):
		return fmt.Errorf("this user may not ask the relay at %s. SocketUser= in the settings of besfort-mcp.socket says who may", path)
	case err != nil:
		return err
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()

	var left atomic.Bool // the client went first
	go func() {
		_, err := io.Copy(c, stdin)
		if err == nil {
			left.Store(true)
		}
		_ = c.(*net.UnixConn).CloseWrite() // the relay still writes down what runs
	}()
	n, err := io.Copy(stdout, c)
	switch {
	case ctx.Err() != nil, left.Load():
		return nil
	case n == 0:
		return errors.New("the relay stopped before it said anything. Why: sudo journalctl -u 'besfort-mcp@*' -n 20")
	case err != nil:
		return fmt.Errorf("the connection to the relay broke: %w", err)
	}
	return errors.New("the relay stopped. Why: sudo journalctl -u 'besfort-mcp@*' -n 20")
}
