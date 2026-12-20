package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"
)

const genesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// AuditRecord defines the schema for analytics/security logs
type AuditRecord struct {
	Timestamp    time.Time `json:"timestamp"`
	EventID      string    `json:"event_id"`
	RequestID    string    `json:"request_id,omitempty"`
	SessionID    string    `json:"session_id,omitempty"`
	AgentID      string    `json:"agent_id,omitempty"`
	TraceID      string    `json:"trace_id,omitempty"`
	UserIdentity string    `json:"user_identity"`
	AuthMethod   string    `json:"auth_method,omitempty"`
	SPIFFEID     string    `json:"spiffe_id,omitempty"`
	Action       string    `json:"action"`
	ToolName     string    `json:"tool_name,omitempty"`
	PolicyRuleID string    `json:"policy_rule_id,omitempty"`
	InputHash    string    `json:"input_hash"`
	OutputHash   string    `json:"output_hash"`
	Status       string    `json:"status"`
	Latency      int64     `json:"latency_ms"`
	PrevHash     string    `json:"prev_hash,omitempty"`
	RecordHash   string    `json:"record_hash,omitempty"`
}

// ComputeHash returns SHA-256 hex string of data
func ComputeHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// AuditLogger manages audit output destinations and optional SHA-256 hash chaining.
type AuditLogger struct {
	file          *os.File
	mu            sync.Mutex
	hashChain     bool
	lastChainHash string
}

var (
	loggerMu      sync.RWMutex
	defaultLogger *AuditLogger
)

// InitAuditFile opens an audit log file for appending.
// If filePath is empty, audit records are only written to slog (stdout).
func InitAuditFile(filePath string) {
	InitAuditFileWithChain(filePath, false)
}

// InitAuditFileWithChain opens an audit log file and optionally enables SHA-256 hash chaining.
func InitAuditFileWithChain(filePath string, hashChain bool) {
	loggerMu.Lock()
	defer loggerMu.Unlock()

	if filePath == "" {
		if hashChain {
			defaultLogger = &AuditLogger{hashChain: true, lastChainHash: genesisHash}
		}
		return
	}
	f, err := os.OpenFile(filePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		slog.Error("Failed to open audit file, audit will only go to stdout", "path", filePath, "err", err)
		return
	}
	defaultLogger = &AuditLogger{
		file:          f,
		hashChain:     hashChain,
		lastChainHash: genesisHash,
	}
	slog.Info("Audit file logging enabled", "path", filePath, "hash_chain", hashChain)
}

// Log writes the audit record to slog AND to the audit file (if configured).
func (a *AuditRecord) Log() {
	loggerMu.RLock()
	lg := defaultLogger
	loggerMu.RUnlock()

	var b []byte
	if lg != nil {
		lg.mu.Lock()
		if lg.hashChain {
			a.PrevHash = lg.lastChainHash
			a.RecordHash = ""
			unsigned, _ := json.Marshal(a)
			a.RecordHash = ComputeHash(unsigned)
			lg.lastChainHash = a.RecordHash
		}
		b, _ = json.Marshal(a)
		if lg.file != nil {
			_, _ = lg.file.Write(append(b, '\n'))
		}
		lg.mu.Unlock()
	} else {
		b, _ = json.Marshal(a)
	}

	slog.Info("AUDIT_RECORD", "record", string(b))
}

// CloseAuditFile closes the audit log file handle.
func CloseAuditFile() {
	loggerMu.Lock()
	defer loggerMu.Unlock()
	if defaultLogger != nil && defaultLogger.file != nil {
		_ = defaultLogger.file.Close()
		defaultLogger.file = nil
	}
}

// VerifyAuditChain validates a SHA-256 hash-chained JSONL audit log file.
// Returns the number of verified records or an error pointing to the first tampered line.
func VerifyAuditChain(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	expectedPrev := genesisHash
	count := 0
	lineNum := 0

	for sc.Scan() {
		lineNum++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec AuditRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return count, fmt.Errorf("line %d: invalid JSON: %w", lineNum, err)
		}
		if rec.PrevHash != expectedPrev {
			return count, fmt.Errorf("line %d: prev_hash mismatch (expected %s, got %s)", lineNum, expectedPrev, rec.PrevHash)
		}
		recorded := rec.RecordHash
		rec.RecordHash = ""
		unsigned, _ := json.Marshal(&rec)
		computed := ComputeHash(unsigned)
		if recorded != computed {
			return count, fmt.Errorf("line %d: record_hash mismatch (tampered record)", lineNum)
		}
		expectedPrev = recorded
		count++
	}
	if err := sc.Err(); err != nil {
		return count, err
	}
	return count, nil
}
