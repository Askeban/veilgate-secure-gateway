package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

const maxAdapterBodyBytes = 10 * 1024 * 1024 // 10 MiB

type stdioBridge struct {
	mu     sync.Mutex
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
}

func newStdioBridge(command string, args []string) (*stdioBridge, error) {
	cmd := exec.Command(command, args...)
	cmd.Stderr = os.Stderr

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}

	if err := cmd.Start(); err != nil {
		return nil, err
	}

	return &stdioBridge{
		cmd:    cmd,
		stdin:  stdin,
		stdout: bufio.NewReaderSize(stdoutPipe, 64*1024),
	}, nil
}

func (b *stdioBridge) exchange(payload []byte) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	// Compact to a single line so stdio framing stays newline-delimited.
	line := bytes.ReplaceAll(bytes.TrimSpace(payload), []byte("\n"), []byte(" "))
	line = append(line, '\n')

	if _, err := b.stdin.Write(line); err != nil {
		return nil, err
	}

	resp, err := b.stdout.ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	return bytes.TrimSpace(resp), nil
}

func (b *stdioBridge) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stdin != nil {
		_ = b.stdin.Close()
	}
	if b.cmd != nil && b.cmd.Process != nil {
		_ = b.cmd.Process.Kill()
		_, _ = b.cmd.Process.Wait()
	}
}

func main() {
	cmdFlag := flag.String("cmd", "", "Command to spawn for the stdio MCP server (required)")
	argsFlag := flag.String("args", "", "Optional space-separated arguments for the stdio command")
	addrFlag := flag.String("addr", ":9090", "HTTP listen address")
	flag.Parse()

	if strings.TrimSpace(*cmdFlag) == "" {
		slog.Error("--cmd flag is required")
		os.Exit(1)
	}

	var args []string
	if strings.TrimSpace(*argsFlag) != "" {
		args = strings.Fields(*argsFlag)
	}

	bridge, err := newStdioBridge(*cmdFlag, args)
	if err != nil {
		slog.Error("Failed to start stdio MCP process", "cmd", *cmdFlag, "err", err)
		os.Exit(1)
	}
	defer bridge.close()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})

	mux.HandleFunc("POST /message", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxAdapterBodyBytes)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "Failed to read body", http.StatusBadRequest)
			return
		}

		resp, err := bridge.exchange(body)
		if err != nil {
			slog.Error("Stdio exchange failed", "err", err)
			http.Error(w, "Upstream stdio error", http.StatusBadGateway)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(resp)
	})

	srv := &http.Server{
		Addr:              *addrFlag,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	done := make(chan os.Signal, 1)
	signal.Notify(done, os.Interrupt, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		slog.Info("Starting Veilgate Stdio HTTP Adapter", "addr", *addrFlag, "cmd", *cmdFlag)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("Adapter server failed", "err", err)
			close(done)
		}
	}()

	<-done
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}
