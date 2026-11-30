package tadah

// Surface forms (SPEC §6.6) for fakes that are not people: a fake takes the
// shape of the real surface it replaces, so identifiers stay identifiers and
// phone numbers keep their separators.

import "strings"

// identifierForm joins the words of a multi-word fake the way the identifier
// it replaces joins its own: acme_corp -> hidden_leaf_village, AcmeCorp ->
// HiddenLeafVillage, acme-corp and acmecorp -> hidden-leaf-village. Words are
// split at spaces and hyphens, so a hyphenated pin ("Ta-dah Holdings") also
// becomes one valid identifier ("TaDahHoldings").
func identifierForm(fake, s string) string {
	words := strings.FieldsFunc(fake, func(r rune) bool { return r == ' ' || r == '-' })
	var out string
	switch {
	case strings.Contains(s, "_"):
		out = strings.Join(words, "_")
	case !strings.ContainsAny(s, "-_") && len(s) > 1 && hasUpper(s[1:]) && hasLower(s):
		for i, w := range words {
			if i == 0 && s[0] >= 'a' && s[0] <= 'z' {
				out += lowerStr(w)
			} else {
				out += titleWord(w)
			}
		}
	default:
		out = strings.Join(words, "-")
	}
	if !hasUpper(s) {
		out = lowerStr(out)
	}
	return out
}

func titleWord(w string) string {
	if w == "" {
		return w
	}
	return upperStr(w[:1]) + w[1:]
}

// reseparate gives a fake whose groups are separated by spaces or hyphens
// (a phone number) the separator the real surface uses between its digits:
// "+61 412 345 678" keeps spaces, "0412345678" and "+61412345678" none,
// "555-123-4567" hyphens, "555.123.4567" dots.
func reseparate(fake, s string) string {
	if !strings.ContainsAny(fake, " -") {
		return fake
	}
	sep := ""
	for i := 1; i+1 < len(s); i++ {
		if (s[i] == ' ' || s[i] == '-' || s[i] == '.') && isDigit(s[i-1]) && isDigit(s[i+1]) {
			sep = s[i : i+1]
			break
		}
	}
	return strings.Join(strings.FieldsFunc(fake, func(r rune) bool { return r == ' ' || r == '-' }), sep)
}
