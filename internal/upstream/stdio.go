package upstream

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"

	"github.com/Askeban/veilgate-secure-gateway/internal/config"
)

// StdioClient manages an inline local stdio MCP server subprocess with
// serialized newline-delimited JSON-RPC framing and lazy/auto-restart on crash.
type StdioClient struct {
	cfg config.StdioConfig

	mu     sync.Mutex
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
}

func NewStdioClient(cfg config.StdioConfig) *StdioClient {
	return &StdioClient{cfg: cfg}
}

func (c *StdioClient) ensureStartedLocked() error {
	if c.cmd != nil && c.cmd.Process != nil && c.cmd.ProcessState == nil {
		return nil
	}
	if strings.TrimSpace(c.cfg.Cmd) == "" {
		return errors.New("stdio upstream requires stdio.cmd")
	}

	cmd := exec.Command(c.cfg.Cmd, c.cfg.Args...)
	cmd.Stderr = os.Stderr
	if len(c.cfg.Env) > 0 {
		env := os.Environ()
		for k, v := range c.cfg.Env {
			resolved, err := ResolveSecret(v)
			if err != nil {
				return fmt.Errorf("resolve stdio env %s: %w", k, err)
			}
			env = append(env, k+"="+resolved)
		}
		cmd.Env = env
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start stdio MCP %q: %w", c.cfg.Cmd, err)
	}

	c.cmd = cmd
	c.stdin = stdin
	c.stdout = bufio.NewReaderSize(stdoutPipe, 64*1024)
	return nil
}

// Exchange sends one JSON-RPC request line to the subprocess and reads one response line.
func (c *StdioClient) Exchange(ctx context.Context, payload []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.ensureStartedLocked(); err != nil {
		return nil, err
	}

	line := bytes.ReplaceAll(bytes.TrimSpace(payload), []byte("\n"), []byte(" "))
	line = append(line, '\n')

	if _, err := c.stdin.Write(line); err != nil {
		c.resetLocked()
		return nil, fmt.Errorf("stdio write: %w", err)
	}

	resp, err := c.stdout.ReadBytes('\n')
	if err != nil {
		c.resetLocked()
		return nil, fmt.Errorf("stdio read: %w", err)
	}
	return bytes.TrimSpace(resp), nil
}

func (c *StdioClient) resetLocked() {
	if c.stdin != nil {
		_ = c.stdin.Close()
		c.stdin = nil
	}
	if c.cmd != nil && c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
		_, _ = c.cmd.Process.Wait()
	}
	c.cmd = nil
	c.stdout = nil
}

// Close terminates the child stdio process cleanly.
func (c *StdioClient) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.resetLocked()
}
