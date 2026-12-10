package jobrunner

import (
	"sort"
	"strings"
	"unicode/utf16"
)

// StripEnvKeys returns a copy of base with every "KEY=VALUE" entry whose key
// matches one of keys (case-insensitively) removed. Entries that do not look
// like KEY=VALUE are kept as-is; MergeEnv drops them later anyway.
//
// It is used by SkipEnvProxy launches so an inherited shell proxy cannot leak
// into an arg_only probe.
func StripEnvKeys(base []string, keys ...string) []string {
	drop := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		name := strings.ToUpper(strings.TrimSpace(k))
		if name == "" {
			continue
		}
		drop[name] = struct{}{}
	}
	out := make([]string, 0, len(base))
	for _, kv := range base {
		idx := strings.IndexByte(kv, '=')
		if idx > 0 {
			if _, ok := drop[strings.ToUpper(kv[:idx])]; ok {
				continue
			}
		}
		out = append(out, kv)
	}
	return out
}

// MergeEnv merges inherited "KEY=VALUE" entries with ordered override layers
// using Windows semantics: variable names are case-insensitive, so an override
// of "HTTP_PROXY" must replace an inherited "http_proxy" instead of leaving
// two conflicting keys behind.
//
// Layers are applied in order, so a later layer always beats an earlier one no
// matter how its keys are cased. Inside a single layer the keys are sorted
// before being written, so the result never depends on Go's randomised map
// iteration order.
//
// Malformed entries (no '=', or the pseudo entries Windows uses for per-drive
// current directories such as "=C:=C:\\") are dropped.
func MergeEnv(base []string, layers ...map[string]string) []string {
	merged := make(map[string]string, len(base))
	for _, kv := range base {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		merged[strings.ToUpper(kv[:idx])] = kv
	}

	for _, layer := range layers {
		keys := make([]string, 0, len(layer))
		for k := range layer {
			if strings.TrimSpace(k) == "" || strings.ContainsAny(k, "=\x00") {
				continue
			}
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			ui, uj := strings.ToUpper(keys[i]), strings.ToUpper(keys[j])
			if ui != uj {
				return ui < uj
			}
			return keys[i] < keys[j]
		})
		for _, k := range keys {
			merged[strings.ToUpper(k)] = k + "=" + layer[k]
		}
	}

	outKeys := make([]string, 0, len(merged))
	for k := range merged {
		outKeys = append(outKeys, k)
	}
	sort.Strings(outKeys)

	res := make([]string, 0, len(outKeys))
	for _, k := range outKeys {
		res = append(res, merged[k])
	}
	return res
}

// envBlockUTF16 builds the double-NUL terminated UTF-16 environment block that
// CreateProcessW expects when CREATE_UNICODE_ENVIRONMENT is set.
func envBlockUTF16(env []string) []uint16 {
	if len(env) == 0 {
		return []uint16{0, 0}
	}
	var block []uint16
	for _, kv := range env {
		block = append(block, utf16.Encode([]rune(kv))...)
		block = append(block, 0)
	}
	block = append(block, 0)
	return block
}
