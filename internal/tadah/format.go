package tadah

// Substitute formats (SPEC §3.2). A fake must be in the format of the value it
// replaces, so that code and people reading the anonymised copy still parse it:
// a person is "First Last", a host label is DNS-safe and NetBIOS-short, an
// e-mail address is local@domain. The ruleset declares the format of every
// category ("format", "max_length") and of every context list ("list_formats");
// the context is checked when it is loaded and every fake is checked when it
// is generated or pinned.

import (
	"regexp"
	"strconv"
	"strings"
)

// compileFormat compiles a format regex of the ruleset. Formats must be
// anchored (start with ^, end with $) so a partial match cannot pass.
func compileFormat(what, pattern string) *regexp.Regexp {
	if len(pattern) < 2 || pattern[0] != '^' || pattern[len(pattern)-1] != '$' {
		panic(errorf("%s: format %q must start with ^ and end with $", what, pattern))
	}
	return compileRe(pattern)
}

// checkListFormats is SPEC §3.2: every item of every context list that
// ruleset.json:list_formats names must match that list's format. A list the
// context does not define is skipped (a context may use its own lists).
func (core *Core) checkListFormats() {
	formats := getObj(core.ruleset, "list_formats")
	for _, name := range sortedKeys(formats) {
		pattern, ok := formats[name].(string)
		if !ok {
			panic(errorf("list_formats.%s must be a string", name))
		}
		re := compileFormat("list_formats."+name, pattern)
		if _, ok := core.lists[name]; !ok {
			continue
		}
		for _, item := range core.blist(name) {
			if !re.MatchString(item) {
				panic(errorf("context list '%s': item %q does not match its format %s (ruleset list_formats)", name, item, pattern))
			}
		}
	}
}

// longest is the length of the longest string of a list.
func longest(list []string) int {
	n := 0
	for _, s := range list {
		n = max(n, len(s))
	}
	return n
}

// maxLen is the length of the longest string the template can render.
func (t *template) maxLen() int {
	n := 0
	for _, tok := range t.tokens {
		switch tok.kind {
		case tokLit:
			n += len(tok.lit)
		case tokDigit:
			n++
		default:
			n += longest(tok.list)
		}
	}
	return n
}

// checkMaxLengths is SPEC §3.2: where a category declares max_length, the
// longest fake its template or person generator can render must fit. This is
// a static bound, so a context that could produce an over-long fake for some
// unlucky value is rejected when it is loaded, not in the middle of a run.
func (core *Core) checkMaxLengths() {
	for _, name := range sortedKeys(core.categories) {
		c := core.categories[name]
		if c.maxLen == 0 || !c.enabled {
			continue
		}
		var got int
		switch getStr(c.generator, "type", "") {
		case "template":
			ts := core.tset(getStr(c.generator, "templates", ""))
			for _, t := range ts.templates {
				got = max(got, t.maxLen())
			}
		case "person":
			got = longest(core.blist(getStr(c.generator, "first", ""))) + 1 +
				longest(core.blist(getStr(c.generator, "last", "")))
		default:
			continue
		}
		if got > c.maxLen {
			panic(errorf("category %s: the context can produce a fake of %d characters, longer than max_length %d", name, got, c.maxLen))
		}
	}
}

// checkFormat is SPEC §3.2: a canonical fake (generated, taken from a canary
// or pinned in terms.json) must match its category's format, length bound and
// validator. It panics with an error that names the category and the value.
func (m *mapper) checkFormat(c *category, key, fake, origin string) {
	switch {
	case c.format != nil && !c.format.MatchString(fake):
		panic(errorf("%s %q for %s '%s' does not match the %s format %s (ruleset categories.%s.format; "+
			"override \"format\" for the category in the workspace config.json to allow it)",
			origin, fake, c.name, key, c.name, c.format, c.name))
	case c.maxLen > 0 && len(fake) > c.maxLen:
		panic(errorf("%s %q for %s '%s' is %d characters, longer than the max_length %d of category %s",
			origin, fake, c.name, key, len(fake), c.maxLen, c.name))
	case c.validator != "" && !validate(c.validator, []byte(fake)):
		panic(errorf("%s %q for %s '%s' fails the %s validator of category %s", origin, fake, c.name, key, c.validator, c.name))
	}
}

// fixedDigitsFor is the "fixed_digits" prefix of a shape generator for a key.
// It is a string, or an object mapping a count of digits in the key to a
// string, with an optional "default": a card number keeps the test prefix of
// its brand and length (a 15-digit number is American Express, so it is not
// given a Visa prefix).
func fixedDigitsFor(gen obj, key string) string {
	switch v := gen["fixed_digits"].(type) {
	case string:
		return v
	case map[string]any:
		digits := 0
		for i := 0; i < len(key); i++ {
			if isDigit(key[i]) {
				digits++
			}
		}
		if s, ok := v[strconv.Itoa(digits)].(string); ok {
			return s
		}
		s, _ := v["default"].(string)
		return s
	}
	return ""
}

// keepPrefixFor is how many leading bytes of a key a shape generator keeps:
// "keep_prefix", or the longest of "keep_prefixes" the key starts with. A token
// family whose prefixes differ in length (ghp_, github_pat_) keeps each whole.
func keepPrefixFor(gen obj, key string) int {
	n := int(getNum(gen, "keep_prefix", 0))
	if _, ok := gen["keep_prefixes"]; ok {
		for _, p := range getStrList(gen, "keep_prefixes") {
			if strings.HasPrefix(key, p) {
				n = max(n, len(p))
			}
		}
	}
	return n
}
