package security

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
)

// PinMode controls how tool schema hashes are handled.
type PinMode string

const (
	PinModeOff     PinMode = "off"
	PinModeObserve PinMode = "observe"
	PinModeEnforce PinMode = "enforce"
)

// ToolPinResult reports the verification verdict for a tool definition.
type ToolPinResult struct {
	Allowed  bool
	Hash     string
	Expected string
	Reason   string // "", "unpinned", "rug_pull_mismatch"
}

// ToolPinner verifies MCP tool definitions against SHA-256 canonical JSON pins
// using the exact same {description, inputSchema, name} canonical contract as Taintwall.
type ToolPinner struct {
	mu       sync.RWMutex
	mode     PinMode
	lockfile string
	pins     map[string]string // namespaced tool name -> normalized 64-hex sha256
	blocked  map[string]string // namespaced tool name -> reason (blocked on rug-pull)
}

func NewToolPinner(mode string, lockfile string, inlinePins map[string]string) (*ToolPinner, error) {
	m := PinMode(strings.ToLower(strings.TrimSpace(mode)))
	if m == "" {
		m = PinModeOff
	}
	tp := &ToolPinner{
		mode:     m,
		lockfile: strings.TrimSpace(lockfile),
		pins:     make(map[string]string),
		blocked:  make(map[string]string),
	}

	if tp.lockfile != "" {
		if b, err := os.ReadFile(tp.lockfile); err == nil {
			var filePins map[string]string
			if err := json.Unmarshal(b, &filePins); err != nil {
				return nil, fmt.Errorf("parse tool lockfile %q: %w", tp.lockfile, err)
			}
			for k, v := range filePins {
				norm, err := NormalizePinHash(v)
				if err != nil {
					return nil, fmt.Errorf("lockfile pin %q: %w", k, err)
				}
				tp.pins[k] = norm
			}
		}
	}

	for k, v := range inlinePins {
		norm, err := NormalizePinHash(v)
		if err != nil {
			return nil, fmt.Errorf("inline pin %q: %w", k, err)
		}
		tp.pins[k] = norm
	}

	return tp, nil
}

func (tp *ToolPinner) Mode() PinMode {
	if tp == nil {
		return PinModeOff
	}
	return tp.mode
}

// VerifyTool checks a tool's canonical hash against the pinned digest.
// In observe mode, new/changed hashes are recorded and logged without blocking.
// In enforce mode, unpinned or mutated tools (rug pulls) are denied and quarantined.
func (tp *ToolPinner) VerifyTool(namespacedName, description string, inputSchema json.RawMessage) ToolPinResult {
	if tp == nil || tp.mode == PinModeOff {
		return ToolPinResult{Allowed: true}
	}

	hash, err := ComputeToolHash(namespacedName, description, inputSchema)
	if err != nil {
		if tp.mode == PinModeEnforce {
			return ToolPinResult{Allowed: false, Reason: "canonicalize_error"}
		}
		return ToolPinResult{Allowed: true, Reason: "canonicalize_error"}
	}

	tp.mu.Lock()
	defer tp.mu.Unlock()

	expected, pinned := tp.pins[namespacedName]
	if !pinned {
		if tp.mode == PinModeObserve {
			tp.pins[namespacedName] = hash
			slog.Info("Tool pin observed", "tool", namespacedName, "sha256", hash)
			return ToolPinResult{Allowed: true, Hash: hash}
		}
		tp.blocked[namespacedName] = "unpinned"
		slog.Warn("Tool blocked: unpinned in enforce mode", "tool", namespacedName, "sha256", hash)
		return ToolPinResult{Allowed: false, Hash: hash, Reason: "unpinned"}
	}

	if expected != hash {
		if tp.mode == PinModeObserve {
			slog.Warn("Tool definition drift detected (observe)", "tool", namespacedName, "expected", expected, "actual", hash)
			return ToolPinResult{Allowed: true, Hash: hash, Expected: expected, Reason: "rug_pull_mismatch"}
		}
		tp.blocked[namespacedName] = "rug_pull_mismatch"
		slog.Error("RUG PULL DETECTED: tool definition hash mismatch", "tool", namespacedName, "expected", expected, "actual", hash)
		return ToolPinResult{Allowed: false, Hash: hash, Expected: expected, Reason: "rug_pull_mismatch"}
	}

	delete(tp.blocked, namespacedName)
	return ToolPinResult{Allowed: true, Hash: hash, Expected: expected}
}

// IsBlocked returns true if a tool was quarantined for unpinned/rug-pull violation.
func (tp *ToolPinner) IsBlocked(namespacedName string) (bool, string) {
	if tp == nil || tp.mode != PinModeEnforce {
		return false, ""
	}
	tp.mu.RLock()
	defer tp.mu.RUnlock()
	if reason, ok := tp.blocked[namespacedName]; ok {
		return true, reason
	}
	if _, pinned := tp.pins[namespacedName]; !pinned {
		return true, "unpinned"
	}
	return false, ""
}

// SaveLockfile writes all observed/verified pins to disk in deterministic JSON format.
func (tp *ToolPinner) SaveLockfile(path string) error {
	tp.mu.RLock()
	defer tp.mu.RUnlock()
	b, err := json.MarshalIndent(tp.pins, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0644)
}

// NormalizePinHash validates and normalizes a 64-hex SHA-256 hash (Taintwall-compatible).
func NormalizePinHash(raw string) (string, error) {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimPrefix(s, "sha256:")
	if len(s) != 64 {
		return "", fmt.Errorf("invalid sha256 pin hash length %d (expected 64 hex chars)", len(s))
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", fmt.Errorf("invalid hex character %q in sha256 pin hash", c)
		}
	}
	return s, nil
}

// ComputeToolHash produces a Taintwall-compatible canonical JSON SHA-256 digest
// over {"description":...,"inputSchema":...,"name":...}.
func ComputeToolHash(name, description string, inputSchema json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(inputSchema)
	if len(trimmed) == 0 {
		trimmed = []byte("{}")
	}
	canonSchema, err := canonicalizeJSON(trimmed)
	if err != nil {
		return "", err
	}
	descJSON, _ := json.Marshal(description)
	nameJSON, _ := json.Marshal(name)

	var buf bytes.Buffer
	buf.WriteString(`{"description":`)
	buf.Write(descJSON)
	buf.WriteString(`,"inputSchema":`)
	buf.Write(canonSchema)
	buf.WriteString(`,"name":`)
	buf.Write(nameJSON)
	buf.WriteByte('}')

	sum := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(sum[:]), nil
}

func canonicalizeJSON(raw []byte) ([]byte, error) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonical(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	default:
		b, err := json.Marshal(val)
		if err != nil {
			return err
		}
		buf.Write(b)
	}
	return nil
}
