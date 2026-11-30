package tadah

// Person forms (SPEC §6.6). A fake person is the canonical "First Last"; the
// surface it replaces decides the form: "Last, First", "first.last",
// "first_last", "flast", "FirstLast", "J. Smith", with the same separators,
// case and trailing digits as the real value.

import (
	"strings"
	"unicode"
)

// personForm renders the canonical fake person ("First Last") in the form of
// the surface s it replaces.
func personForm(fake, s string) string {
	first, last := fake, ""
	if sp := strings.IndexByte(fake, ' '); sp >= 0 {
		first, last = fake[:sp], fake[sp+1:]
	}
	// A login's trailing digits (jsmith2, john.smith01) are kept as they are.
	core, digits := s, ""
	if t := strings.TrimRight(s, "0123456789"); t != "" && (hasUpper(t) || hasLower(t)) {
		core, digits = t, s[len(t):]
	}
	return upperRule(s, personCore(first, last, core)+digits)
}

func personCore(first, last, s string) string {
	switch {
	case strings.Contains(s, ","):
		left, right, _ := strings.Cut(s, ",")
		sep := ","
		if strings.HasPrefix(right, " ") {
			sep = ", "
		}
		return mimic(strings.TrimSpace(left), last) + sep + mimic(strings.TrimSpace(right), first)
	case strings.Contains(s, " "):
		left, right, _ := strings.Cut(s, " ")
		return mimic(left, first) + " " + mimic(right, last)
	}
	// first.last, first_last, first-last. A hyphen separates only in a login
	// (not mixed case): "Mary-Jane" is one name.
	if i := strings.IndexAny(s, "._-"); i > 0 {
		sep := s[i : i+1]
		parts := strings.Split(s, sep)
		if len(parts) >= 2 && parts[0] != "" && parts[len(parts)-1] != "" && (sep != "-" || !(hasUpper(s) && hasLower(s))) {
			return mimic(parts[0], first) + sep + mimic(parts[len(parts)-1], last)
		}
	}
	// FirstLast, firstLast and FLast: split where lower case meets upper case,
	// or after a single capital initial.
	if i := camelSplit(s); i > 0 {
		return mimic(s[:i], first) + mimic(s[i:], last)
	}
	if (hasUpper(s) || hasLower(s)) && !hasUpper(s) {
		return lowerStr(first[:min(1, len(first))] + last) // jsmith
	}
	return first
}

// camelSplit returns the index where a camel-case or initial-and-surname login
// splits into first and last ("JohnSmith" 4, "johnSmith" 4, "JSmith" 1), or 0.
func camelSplit(s string) int {
	if len(s) < 3 {
		return 0
	}
	isLet := func(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }
	for i := 0; i < len(s); i++ {
		if !isLet(s[i]) {
			return 0
		}
	}
	for i := 1; i < len(s); i++ {
		if 'a' <= s[i-1] && s[i-1] <= 'z' && 'A' <= s[i] && s[i] <= 'Z' {
			return i
		}
	}
	if 'A' <= s[0] && s[0] <= 'Z' && 'A' <= s[1] && s[1] <= 'Z' && 'a' <= s[2] && s[2] <= 'z' {
		return 1 // JSmith
	}
	return 0
}

// mimic writes word in the form of the real name part it replaces: an initial
// ("J", "j.") stays an initial, and upper, lower and Title case are kept.
func mimic(part, word string) string {
	if word == "" {
		return part
	}
	letters := strings.TrimSuffix(part, ".")
	if r := []rune(letters); len(r) == 1 && unicode.IsLetter(r[0]) {
		return matchCase(letters, word[:1]) + part[len(letters):]
	}
	return matchCase(part, word)
}

func matchCase(part, word string) string {
	var upper, lower bool
	for _, r := range part {
		upper = upper || unicode.IsUpper(r)
		lower = lower || unicode.IsLower(r)
	}
	switch {
	case upper && !lower:
		return upperStr(word)
	case lower && !upper:
		return lowerStr(word)
	}
	return word
}
