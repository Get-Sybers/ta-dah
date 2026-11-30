package core_test

import (
	"encoding/json"
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"github.com/Get-Sybers/ta-dah/core"
)

// TestRulesetIsConsistent catches broken edits to ruleset.json and the
// contexts: bad regexes, and references to categories, charsets or context
// lists that do not exist.
func TestRulesetIsConsistent(t *testing.T) {
	var rs struct {
		Context    string                    `json:"context"`
		Charsets   map[string]string         `json:"charsets"`
		Categories map[string]map[string]any `json:"categories"`
		Detectors  []map[string]any          `json:"detectors"`
		BulkExtr   struct {
			Recorders map[string]string `json:"recorders"`
		} `json:"bulk_extractor"`
	}
	readJSON(t, "ruleset.json", &rs)
	var ctx struct {
		Lists map[string][]string `json:"lists"`
	}
	readJSON(t, rs.Context, &ctx)

	for name, c := range rs.Categories {
		if b, _ := c["boundary"].(string); b != "" {
			if _, ok := rs.Charsets[b]; !ok {
				t.Errorf("category %s: unknown boundary charset %q", name, b)
			}
		}
		switch c["normalize"] {
		case "lower", "digits", "none", nil:
		default:
			t.Errorf("category %s: unknown normalize %v", name, c["normalize"])
		}
		for _, r := range keepRegexes(c) {
			if _, err := regexp.Compile(r); err != nil {
				t.Errorf("category %s: keep regex %q: %v", name, r, err)
			}
		}
		for g, _ := c["generator"].(map[string]any); g != nil; g, _ = g["fallback"].(map[string]any) {
			switch g["type"] {
			case "template", "person", "email", "domain", "ipv4", "shape", "canary", "uuid":
			default:
				t.Errorf("category %s: unknown generator %v", name, g["type"])
			}
			for _, k := range []string{"templates", "local_templates", "root_templates", "networks", "first", "last"} {
				if l, ok := g[k].(string); ok {
					if _, ok := ctx.Lists[l]; !ok {
						t.Errorf("category %s: generator %s names missing context list %q", name, k, l)
					}
				}
			}
			for _, k := range []string{"domain_category", "mail_domain_category", "label_category", "tenant_label_category", "pair_with"} {
				if ref, ok := g[k].(string); ok {
					if _, ok := rs.Categories[ref]; !ok {
						t.Errorf("category %s: generator %s names unknown category %q", name, k, ref)
					}
				}
			}
		}
	}
	placeholder := regexp.MustCompile(`\{([^}]*)\}`)
	for name, list := range ctx.Lists {
		for _, tmpl := range list {
			for _, m := range placeholder.FindAllStringSubmatch(tmpl, -1) {
				if _, ok := ctx.Lists[m[1]]; !ok {
					t.Errorf("context list %s: template %q names missing list %q", name, tmpl, m[1])
				}
			}
		}
	}
	seen := map[string]bool{}
	for _, d := range rs.Detectors {
		id, _ := d["id"].(string)
		if seen[id] {
			t.Errorf("detector %s: duplicate id", id)
		}
		seen[id] = true
		if fields, ok := d["fields"].([]any); ok {
			if d["category"] != nil {
				t.Errorf("detector %s: a field detector has no category of its own", id)
			}
			for _, f := range fields {
				fm, _ := f.(map[string]any)
				if cat, _ := fm["category"].(string); rs.Categories[cat] == nil {
					t.Errorf("detector %s: field names unknown category %v", id, fm["category"])
				}
			}
		} else if cat, _ := d["category"].(string); rs.Categories[cat] == nil {
			t.Errorf("detector %s: unknown category %v", id, d["category"])
		}
		for _, k := range []string{"pattern", "value", "not_preceded_by", "not_followed_by"} {
			p, ok := d[k].(string)
			if !ok {
				continue
			}
			if _, err := regexp.Compile(p); err != nil {
				t.Errorf("detector %s %s: %v", id, k, err)
			}
			if k == "value" && !strings.HasSuffix(p, "$") {
				t.Errorf("detector %s: value regex must end with $ (SPEC §4.3)", id)
			}
			if ic, _ := d["ignore_case"].(bool); ic && regexp.MustCompile(`[A-Z]`).MatchString(stripEscapes(p)) {
				t.Errorf("detector %s %s: ignore_case patterns are matched against lower-cased data, so must not contain A-Z", id, k)
			}
		}
	}
	for rec, cat := range rs.BulkExtr.Recorders {
		if _, ok := rs.Categories[cat]; !ok {
			t.Errorf("bulk_extractor recorder %s maps to unknown category %q", rec, cat)
		}
	}
}

func readJSON(t *testing.T, name string, v any) {
	t.Helper()
	data, err := fs.ReadFile(core.FS, name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func keepRegexes(c map[string]any) []string {
	keep, _ := c["keep"].(map[string]any)
	list, _ := keep["regex"].([]any)
	var out []string
	for _, r := range list {
		if s, ok := r.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func stripEscapes(p string) string { return regexp.MustCompile(`\\.`).ReplaceAllString(p, "") }
