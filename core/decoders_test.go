package core_test

import (
	"regexp"
	"strings"
	"testing"
)

// TestDecodersAreConsistent checks the decode section of ruleset.json: the
// codecs and categories it names exist, and its regexes follow SPEC §4.8.
func TestDecodersAreConsistent(t *testing.T) {
	var rs struct {
		Charsets   map[string]string         `json:"charsets"`
		Categories map[string]map[string]any `json:"categories"`
		Decoders   []map[string]any          `json:"decoders"`
	}
	readJSON(t, "ruleset.json", &rs)
	codecs := map[string]bool{"base64": true, "jwt": true, "percent": true, "pem": true}
	texts := map[string]bool{"": true, "plain": true, "utf8": true, "utf16le": true}
	upper := regexp.MustCompile(`[A-Z]`)
	seen := map[string]bool{}
	for _, d := range rs.Decoders {
		id, _ := d["id"].(string)
		if id == "" || seen[id] {
			t.Errorf("decoder %q: missing or duplicate id", id)
		}
		seen[id] = true
		if c, _ := d["codec"].(string); !codecs[c] {
			t.Errorf("decoder %s: unknown codec %v", id, d["codec"])
		}
		if m, _ := d["text"].(string); !texts[m] {
			t.Errorf("decoder %s: unknown text mode %v", id, d["text"])
		}
		if b, _ := d["boundary"].(string); b != "" {
			if _, ok := rs.Charsets[b]; !ok {
				t.Errorf("decoder %s: unknown boundary charset %q", id, b)
			}
		}
		ic, _ := d["ignore_case"].(bool)
		for _, k := range []string{"pattern", "value", "not_preceded_by", "not_followed_by"} {
			p, ok := d[k].(string)
			if !ok {
				continue
			}
			if _, err := regexp.Compile(p); err != nil {
				t.Errorf("decoder %s %s: %v", id, k, err)
			}
			if k == "value" && !strings.HasSuffix(p, "$") {
				t.Errorf("decoder %s: value regex must end with $", id)
			}
			if ic && upper.MatchString(stripEscapes(p)) {
				t.Errorf("decoder %s %s: ignore_case patterns are matched against lower-cased text, so must not contain A-Z", id, k)
			}
		}
		exts, _ := d["extract"].([]any)
		for _, e := range exts {
			em, _ := e.(map[string]any)
			re, err := regexp.Compile(em["pattern"].(string))
			if err != nil {
				t.Errorf("decoder %s extract: %v", id, err)
				continue
			}
			fields, _ := em["fields"].([]any)
			if len(fields) == 0 {
				t.Errorf("decoder %s: an extract rule has no fields", id)
			}
			for _, f := range fields {
				fm, _ := f.(map[string]any)
				if cat, _ := fm["category"].(string); rs.Categories[cat] == nil {
					t.Errorf("decoder %s: extract names unknown category %v", id, fm["category"])
				}
				if g, _ := fm["group"].(float64); int(g) < 1 || int(g) > re.NumSubexp() {
					t.Errorf("decoder %s: extract group %v is not in %q", id, fm["group"], re)
				}
			}
		}
	}
	for _, d := range readDetectors(t) {
		id, _ := d["id"].(string)
		for _, n := range asStrings(d["needs"]) {
			if n != strings.ToLower(n) || n == "" {
				t.Errorf("detector %s: needs %q must be lower case and not empty", id, n)
			}
		}
		if fields, ok := d["fields"].([]any); ok {
			re := regexp.MustCompile(d["pattern"].(string))
			for _, f := range fields {
				fm, _ := f.(map[string]any)
				if g, _ := fm["group"].(float64); int(g) < 1 || int(g) > re.NumSubexp() {
					t.Errorf("detector %s: field group %v is not in the pattern", id, fm["group"])
				}
			}
		}
	}
}

func readDetectors(t *testing.T) []map[string]any {
	t.Helper()
	var rs struct {
		Detectors []map[string]any `json:"detectors"`
	}
	readJSON(t, "ruleset.json", &rs)
	return rs.Detectors
}

func asStrings(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, x := range list {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
