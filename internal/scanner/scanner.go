package scanner

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"strings"

	"github.com/Askeban/veilgate-secure-gateway/internal/metrics"
)

// DLPRules defines configurable DLP patterns loaded from JSON
type DLPRules struct {
	InputBlocklist       []string `json:"input_blocklist"`
	OutputRedactPatterns []string `json:"output_redact_patterns"`
	OutputRedactReplace  string   `json:"output_redact_replacement"`
}

// Inspector defines the interface for content inspection
type Inspector interface {
	ScanInput(input string) (bool, string)
	ScanOutput(output string) string
}

// OutputAnnotator inspects output payloads non-destructively and returns matched rule IDs
// (never raw secret substrings) for paired_mode `X-DLP-Hits` propagation to Taintwall.
type OutputAnnotator interface {
	ScanOutputAnnotate(output string) []string
}

type BasicScanner struct {
	rules           DLPRules
	compiledRegexes []*regexp.Regexp
}

func NewBasicScanner() *BasicScanner {
	return NewBasicScannerFromRules("")
}

// NewBasicScannerFromRulesStrict loads DLP rules strictly and returns an error if the
// file cannot be read or parsed, enabling safe hot-reload without silently downgrading
// an active custom scanner to built-in defaults.
func NewBasicScannerFromRulesStrict(rulesPath string) (*BasicScanner, error) {
	if strings.TrimSpace(rulesPath) == "" {
		return nil, fmt.Errorf("dlp rules path is empty")
	}
	b, err := os.ReadFile(rulesPath)
	if err != nil {
		return nil, fmt.Errorf("read dlp rules %q: %w", rulesPath, err)
	}
	var rules DLPRules
	if err := json.Unmarshal(b, &rules); err != nil {
		return nil, fmt.Errorf("parse dlp rules %q: %w", rulesPath, err)
	}
	compiled := make([]*regexp.Regexp, 0, len(rules.OutputRedactPatterns))
	for _, pattern := range rules.OutputRedactPatterns {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("compile dlp regex %q: %w", pattern, err)
		}
		compiled = append(compiled, re)
	}
	return &BasicScanner{
		rules:           rules,
		compiledRegexes: compiled,
	}, nil
}

// NewBasicScannerFromRules loads DLP rules from a JSON file.
// Falls back to sensible defaults if path is empty or file fails to load.
func NewBasicScannerFromRules(rulesPath string) *BasicScanner {
	rules := DLPRules{
		InputBlocklist:       []string{"rm -rf", "wget ", "curl ", ";"},
		OutputRedactPatterns: []string{`sk-[a-zA-Z0-9]{10,}`},
		OutputRedactReplace:  "[REDACTED]",
	}

	if rulesPath != "" {
		b, err := os.ReadFile(rulesPath)
		if err != nil {
			slog.Warn("Failed to load DLP rules, using defaults", "path", rulesPath, "err", err)
		} else {
			if err := json.Unmarshal(b, &rules); err != nil {
				slog.Warn("Failed to parse DLP rules JSON, using defaults", "path", rulesPath, "err", err)
			} else {
				slog.Info("Loaded DLP rules", "path", rulesPath, "input_patterns", len(rules.InputBlocklist), "output_patterns", len(rules.OutputRedactPatterns))
			}
		}
	}

	// Pre-compile output regexes
	var compiled []*regexp.Regexp
	for _, pattern := range rules.OutputRedactPatterns {
		re, err := regexp.Compile(pattern)
		if err != nil {
			slog.Warn("Invalid DLP regex pattern, skipping", "pattern", pattern, "err", err)
			continue
		}
		compiled = append(compiled, re)
	}

	return &BasicScanner{
		rules:           rules,
		compiledRegexes: compiled,
	}
}

func (s *BasicScanner) ScanInput(input string) (bool, string) {
	lower := strings.ToLower(input)
	for _, blocked := range s.rules.InputBlocklist {
		if strings.Contains(lower, strings.ToLower(blocked)) {
			metrics.DLPViolationsTotal.WithLabelValues(blocked).Inc()
			return false, "blocked keyword: " + blocked
		}
	}
	return true, ""
}

func (s *BasicScanner) ScanOutput(output string) string {
	result := output
	metrics.DLPScansTotal.Inc()

	replacement := s.rules.OutputRedactReplace
	if replacement == "" {
		replacement = "[REDACTED]"
	}
	for idx, re := range s.compiledRegexes {
		if re.MatchString(result) {
			// Increment the metric using a stable rule ID (never expose raw org regex patterns on /metrics)
			metrics.DLPRedactionsTotal.WithLabelValues(fmt.Sprintf("dlp_pattern_%d", idx)).Inc()
			result = re.ReplaceAllString(result, replacement)
		}
	}
	return result
}

// ScanOutputAnnotate checks compiled output DLP patterns without modifying bytes,
// returning stable rule IDs ("dlp_pattern_<idx>") so paired Taintwall can mint «sec:<32-hex>» handles.
func (s *BasicScanner) ScanOutputAnnotate(output string) []string {
	metrics.DLPScansTotal.Inc()
	var hits []string
	for idx, re := range s.compiledRegexes {
		if re.MatchString(output) {
			ruleID := fmt.Sprintf("dlp_pattern_%d", idx)
			metrics.DLPAnnotationsTotal.WithLabelValues(ruleID).Inc()
			hits = append(hits, ruleID)
		}
	}
	return hits
}
