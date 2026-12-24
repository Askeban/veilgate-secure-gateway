package scanner

import (
	"encoding/json"
)

// ScanJSONArguments recursively inspects string values inside a JSON payload
// using the underlying Inspector, avoiding false positives on JSON structural tokens.
func ScanJSONArguments(sc Inspector, raw json.RawMessage) (bool, string) {
	if sc == nil || len(raw) == 0 {
		return true, ""
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		// Fall back to raw string scan if not valid JSON
		return sc.ScanInput(string(raw))
	}
	return scanValue(sc, parsed)
}

func scanValue(sc Inspector, v any) (bool, string) {
	switch val := v.(type) {
	case string:
		return sc.ScanInput(val)
	case []any:
		for _, item := range val {
			if ok, reason := scanValue(sc, item); !ok {
				return false, reason
			}
		}
	case map[string]any:
		for key, item := range val {
			if ok, reason := sc.ScanInput(key); !ok {
				return false, reason
			}
			if ok, reason := scanValue(sc, item); !ok {
				return false, reason
			}
		}
	}
	return true, ""
}
