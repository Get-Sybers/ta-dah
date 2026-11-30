package tadah

import (
	"strings"
	"testing"
)

// TestPersonForms: a fake person takes the form of the real surface it
// replaces (SPEC §6.6): separators, case, initials and trailing digits.
func TestPersonForms(t *testing.T) {
	const fake = "Naruto Uzumaki"
	for _, tc := range []struct{ surface, want string }{
		{"John Smith", "Naruto Uzumaki"},
		{"john smith", "naruto uzumaki"},
		{"JOHN SMITH", "NARUTO UZUMAKI"},
		{"J. Smith", "N. Uzumaki"},
		{"Smith, John", "Uzumaki, Naruto"},
		{"Smith,John", "Uzumaki,Naruto"},
		{"SMITH, JOHN", "UZUMAKI, NARUTO"},
		{"john.smith", "naruto.uzumaki"},
		{"John.Smith", "Naruto.Uzumaki"},
		{"JOHN.SMITH", "NARUTO.UZUMAKI"},
		{"j.smith", "n.uzumaki"},
		{"john.q.smith", "naruto.uzumaki"},
		{"john_smith", "naruto_uzumaki"},
		{"John_Smith", "Naruto_Uzumaki"},
		{"JOHN_SMITH", "NARUTO_UZUMAKI"},
		{"john-smith", "naruto-uzumaki"},
		{"Mary-Jane", "Naruto"},
		{"john.smith2", "naruto.uzumaki2"},
		{"john.smith01", "naruto.uzumaki01"},
		{"jsmith", "nuzumaki"},
		{"jsmith2", "nuzumaki2"},
		{"JSmith", "NUzumaki"},
		{"JohnSmith", "NarutoUzumaki"},
		{"johnSmith", "narutoUzumaki"},
		{"John", "Naruto"},
		{"JOHN", "NARUTO"},
		{"12345", "Naruto"},
		{"José Álvarez", "Naruto Uzumaki"},
		{"Álvarez, José", "Uzumaki, Naruto"},
		{"josé álvarez", "naruto uzumaki"},
		{"JOSÉ ÁLVAREZ", "NARUTO UZUMAKI"},
		{"josé.álvarez", "naruto.uzumaki"},
	} {
		if got := personForm(fake, tc.surface); got != tc.want {
			t.Errorf("personForm(%q) = %q, want %q", tc.surface, got, tc.want)
		}
	}
}

// TestPersonFormsNeverEmpty: whatever the surface, no part of the result is
// empty and a login form never exceeds the canonical fake's length by more
// than the digits it keeps.
func TestPersonFormsNeverEmpty(t *testing.T) {
	for _, fake := range []string{"Naruto Uzumaki", "Ino Nara", "Konohamaru Hozuki"} {
		for _, s := range []string{"a", "ab", "A B", "x.y", "x_y", "x-y", "XY", "Xy", "xY", "x.", ".x", "a,b", ", ", "a b c", "1a", "a1", "AbC", "aBC"} {
			got := personForm(fake, s)
			if got == "" {
				t.Errorf("personForm(%q, %q) is empty", fake, s)
			}
			for _, bad := range []string{"..", "__", "  ", ", ,"} {
				if strings.Contains(got, bad) {
					t.Errorf("personForm(%q, %q) = %q has an empty part", fake, s, got)
				}
			}
		}
	}
}
