package main

// Pools: cleaning FGNW's fake data into the lists ta-dah draws substitutes
// from. Every pool item is normalised to the format of the thing it will
// replace (see core/ruleset.json list_formats): a given name is one Title-case
// ASCII token, a host label is DNS-safe and NetBIOS-short, and so on.

import (
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"
)

// foldTable maps the accented Latin letters FGNW uses (and the common Latin-1
// ones) to ASCII. The standard library has no Unicode normalisation, and a
// substitute must be ASCII, so anything not in this table is rejected.
var foldTable = map[rune]string{
	'ā': "a", 'ē': "e", 'ī': "i", 'ō': "o", 'ū': "u",
	'Ā': "A", 'Ē': "E", 'Ī': "I", 'Ō': "O", 'Ū': "U",
	'à': "a", 'á': "a", 'â': "a", 'ä': "a", 'ã': "a", 'å': "a",
	'è': "e", 'é': "e", 'ê': "e", 'ë': "e",
	'ì': "i", 'í': "i", 'î': "i", 'ï': "i",
	'ò': "o", 'ó': "o", 'ô': "o", 'ö': "o", 'õ': "o",
	'ù': "u", 'ú': "u", 'û': "u", 'ü': "u",
	'ç': "c", 'ñ': "n",
	'À': "A", 'Á': "A", 'Â': "A", 'Ä': "A", 'È': "E", 'É': "E", 'Ê': "E", 'Ë': "E",
	'Ì': "I", 'Í': "I", 'Î': "I", 'Ï': "I", 'Ò': "O", 'Ó': "O", 'Ô': "O", 'Ö': "O",
	'Ù': "U", 'Ú': "U", 'Û': "U", 'Ü': "U", 'Ç': "C", 'Ñ': "N",
	'’': "'", '‘': "'", '–': "-", '—': "-",
}

// foldASCII returns s with accents removed; ok is false if a non-ASCII rune
// without a fold remains.
func foldASCII(s string) (string, bool) {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x80:
			b.WriteRune(r)
		default:
			f, ok := foldTable[r]
			if !ok {
				return "", false
			}
			b.WriteString(f)
		}
	}
	return b.String(), true
}

func isLetters(s string) bool {
	for i := 0; i < len(s); i++ {
		if !(s[i] >= 'a' && s[i] <= 'z' || s[i] >= 'A' && s[i] <= 'Z') {
			return false
		}
	}
	return s != ""
}

func titleCase(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + strings.ToLower(s[1:])
}

// nameToken turns one name into a single Title-case ASCII token of 3 to 12
// letters ("Kidō" -> "Kido", "TenTen" -> "Tenten"). Names with spaces,
// hyphens, digits or apostrophes are rejected: a substitute person is
// "First Last" and its login forms must stay one word each.
func nameToken(s string) (string, bool) {
	f, ok := foldASCII(strings.TrimSpace(s))
	if !ok || len(f) < 3 || len(f) > 12 || !isLetters(f) {
		return "", false
	}
	return titleCase(f), true
}

// orderedSet keeps first-seen order and drops case-insensitive duplicates.
type orderedSet struct {
	seen  map[string]bool
	items []string
}

func newSet() *orderedSet { return &orderedSet{seen: map[string]bool{}} }

func (o *orderedSet) add(s string) bool {
	k := strings.ToLower(s)
	if o.seen[k] {
		return false
	}
	o.seen[k] = true
	o.items = append(o.items, s)
	return true
}

func (o *orderedSet) has(s string) bool { return o.seen[strings.ToLower(s)] }

// maxLoginLen is the legacy sAMAccountName limit. A substitute person is
// "First Last" and the login forms are "first.last" (same length) and "flast",
// so every pair must fit.
const maxLoginLen = 20

// notSurnames are the words FGNW's AD export puts in the surname attribute
// where a character has no family name: titles and group placeholders.
var notSurnames = map[string]bool{"Daimyo": true, "Dawn": true, "Leader": true}

// notGivenNames are English descriptors FGNW uses as the given name of titled,
// nicknamed or variant characters (Fire Daimyo, Killer B, Rock Lee); they are
// not personal names.
var notGivenNames = map[string]bool{
	"Fire": true, "Wind": true, "Mecha": true, "Killer": true, "Pain": true, "Might": true, "Rock": true,
}

// isPerson reports whether a character is a person: not a tailed beast (village
// "Born of Chakra") and not a summoned animal (group "... Summons").
func isPerson(c character) bool {
	if c.Village == "Born of Chakra" {
		return false
	}
	for _, g := range c.Groups {
		if strings.HasSuffix(g, " Summons") {
			return false
		}
	}
	return true
}

var clanRe = regexp.MustCompile(`^([A-Z][a-z]{2,11}) Clan(?: \([a-z]+\))?$`)

// namePools holds the person-name pools.
type namePools struct {
	First, Last []string
}

// buildNames derives the given-name and surname pools. A surname must be a
// real family name: not the character's own given name (FGNW repeats it for
// single-name characters), not another character's given name, and not a
// placeholder. Clan names from group memberships are family names too.
func buildNames(chars []character, lab adLab) namePools {
	nonPerson := map[string]bool{}
	for _, c := range chars {
		if !isPerson(c) {
			nonPerson[c.Login] = true
		}
	}
	given, last := newSet(), newSet()
	givenSeen := map[string]bool{}
	addGiven := func(raw string) {
		if t, ok := nameToken(raw); ok && !notGivenNames[t] {
			given.add(t)
			givenSeen[strings.ToLower(t)] = true
		}
	}
	for _, c := range chars {
		if isPerson(c) {
			addGiven(c.Given)
		}
	}
	for _, d := range lab.Domains {
		for _, u := range d.Users {
			if !nonPerson[u.Login] {
				addGiven(u.Given)
			}
		}
	}
	// addLast adds a surname. A family name is not a title or placeholder, not
	// the character's own given name (FGNW repeats it for single-name
	// characters) and not another character's given name; a clan name is
	// exempt from the last rule.
	addLast := func(raw, ownGiven string, clan bool) {
		t, ok := nameToken(raw)
		if !ok || notSurnames[t] {
			return
		}
		if !clan && givenSeen[strings.ToLower(t)] {
			return
		}
		if own, ok := nameToken(ownGiven); ok && strings.EqualFold(own, t) {
			return
		}
		last.add(t)
	}
	for _, c := range chars {
		if c.Surname != "" && isPerson(c) {
			addLast(c.Surname, c.Given, false)
		}
	}
	for _, d := range lab.Domains {
		for _, u := range d.Users {
			if !nonPerson[u.Login] {
				addLast(u.Surname, u.Given, false)
			}
		}
	}
	clans := func(groups []string) {
		for _, g := range groups {
			if m := clanRe.FindStringSubmatch(g); m != nil {
				addLast(m[1], "", true)
			}
		}
	}
	for _, c := range chars {
		clans(c.Groups)
	}
	for _, d := range lab.Domains {
		clans(d.Groups)
		for _, u := range d.Users {
			clans(u.Groups)
		}
	}
	first, lst := capNames(given.items, last.items, maxLoginLen)
	return namePools{First: first, Last: lst}
}

// capNames keeps only names short enough that "first.last" fits in maxLogin
// characters for every pair, choosing the split of the budget that leaves the
// most pairs.
func capNames(first, last []string, maxLogin int) ([]string, []string) {
	short := func(list []string, n int) []string {
		var out []string
		for _, s := range list {
			if len(s) <= n {
				out = append(out, s)
			}
		}
		return out
	}
	bestF, bestScore := 3, -1
	for f := 3; f <= maxLogin-4; f++ {
		score := len(short(first, f)) * len(short(last, maxLogin-1-f))
		if score > bestScore {
			bestF, bestScore = f, score
		}
	}
	return short(first, bestF), short(last, maxLogin-1-bestF)
}

// ---------------------------------------------------------------------------
// organisations

var orgSuffixes = map[string]bool{
	"Village": true, "Clan": true, "Corps": true, "Council": true, "Division": true,
	"Brigade": true, "Police": true, "Academy": true, "Office": true, "Assembly": true,
	"Company": true, "Wing": true, "Operations": true, "Administration": true,
}

// orgSingles are single-word organisations that no suffix identifies.
var orgSingles = map[string]bool{"Akatsuki": true, "ANBU": true, "Root": true, "Taka": true}

var (
	parenRe = regexp.MustCompile(`\s*\([^)]*\)`)
	orgRe   = regexp.MustCompile(`^[A-Z][A-Za-z]{1,19}( [A-Za-z]{2,19}){0,3}$`)
)

// orgName normalises a group, village or OU name to an organisation name, or
// reports that it is not one.
func orgName(raw string) (string, bool) {
	s, ok := foldASCII(strings.TrimSpace(parenRe.ReplaceAllString(raw, "")))
	if !ok || !orgRe.MatchString(s) || len(s) > 38 {
		return "", false
	}
	words := strings.Fields(s)
	if orgSuffixes[words[len(words)-1]] || (len(words) == 1 && orgSingles[words[0]]) {
		return s, true
	}
	return "", false
}

func buildOrgs(chars []character, lab adLab) []string {
	set := newSet()
	try := func(raw string) {
		if s, ok := orgName(raw); ok {
			set.add(s)
		}
	}
	for _, c := range chars {
		try(c.Village)
		try(c.Department)
		for _, g := range c.Groups {
			try(g)
		}
	}
	for _, d := range lab.Domains {
		for _, o := range d.OUs {
			try(o)
		}
		for _, g := range d.Groups {
			try(g)
		}
		for _, u := range d.Users {
			try(u.City)
			for _, g := range u.Groups {
				try(g)
			}
		}
	}
	sort.SliceStable(set.items, func(i, j int) bool { return orgRank(set.items[i]) < orgRank(set.items[j]) })
	return set.items
}

// orgRank orders villages first, then clans, then the rest (stable within a rank).
func orgRank(s string) int {
	switch {
	case strings.HasSuffix(s, " Village"):
		return 0
	case strings.HasSuffix(s, " Clan"):
		return 1
	}
	return 2
}

// orgKinds are generic business suffixes: "{last_names} {org_kinds}" reads as
// a company ("Uchiha Holdings"). They are format, not FGNW data.
var orgKinds = []string{
	"Logistics", "Analytics", "Holdings", "Consulting", "Engineering", "Freight",
	"Partners", "Systems", "Group", "Labs", "Services", "Trading", "Capital",
	"Industries", "Ventures", "Networks", "Solutions", "Technologies", "Energy",
	"Media", "Security", "Foods",
}

// ---------------------------------------------------------------------------
// project codenames: jutsu names

// A token is romaji when it is built from Hepburn syllables only. That keeps
// the Japanese technique names (Rasengan, Chidori, Kamui) and drops the
// English words of their glosses (Lightning, Release, Shadow).
var romajiRe = regexp.MustCompile(`^(?:[aeiou]|k[aiueo]|g[aiueo]|s[aueo]|z[aueo]|t[aeo]|d[aeo]|n[aiueo]|h[aieo]|b[aiueo]|p[aiueo]|m[aiueo]|r[aiueo]|y[aou]|w[ao]|sh[aiuo]|ch[aiuo]|ts[u]|j[aiuo]|f[u]|[kgnhbpmr]y[auo]|n)+$`)

// notCodenames are English words that happen to parse as romaji (Nine, Iron,
// Damage) and the generic words of technique names.
var notCodenames = map[string]bool{"Jutsu": true, "Sage": true, "Mode": true, "Nine": true, "Iron": true, "Damage": true}

// characterNames returns every given name and surname of every FGNW character,
// lower case, whether or not it made it into a person pool: a codename is a
// technique, never a character.
func characterNames(chars []character, lab adLab) map[string]bool {
	known := map[string]bool{}
	add := func(raw string) {
		if t, ok := nameToken(raw); ok {
			known[strings.ToLower(t)] = true
		}
	}
	for _, c := range chars {
		add(c.Given)
		add(c.Surname)
	}
	for _, d := range lab.Domains {
		for _, u := range d.Users {
			add(u.Given)
			add(u.Surname)
		}
	}
	return known
}

func buildCodenames(lines []string, known map[string]bool) []string {
	set := newSet()
	for _, line := range lines {
		f, ok := foldASCII(line)
		if !ok {
			continue
		}
		for _, w := range strings.FieldsFunc(f, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') }) {
			t := titleCase(w)
			if len(t) < 4 || len(t) > 14 || notCodenames[t] || known[strings.ToLower(t)] {
				continue
			}
			if romajiRe.MatchString(strings.ToLower(t)) {
				set.add(t)
			}
		}
	}
	return set.items
}

// ---------------------------------------------------------------------------
// hosts, domains, places

// genericRoles are common server roles added to the roles FGNW's VM names use
// (dc, mail, ws), so hostname capacity stays above 10,000.
var genericRoles = []string{"srv", "db", "web", "app", "fs", "sql", "vpn", "log", "mon", "git"}

var (
	siteRe = regexp.MustCompile(`^[a-z]{3,8}$`)
	roleRe = regexp.MustCompile(`^[a-z]{2,4}$`)
)

// buildHosts derives the <site>-<role> pools: the sites and roles of FGNW's
// VM names, then the hidden villages seen elsewhere in FGNW, then generic roles.
func buildHosts(vms []vm, stems []string) (sites, roles []string) {
	s, r := newSet(), newSet()
	for _, v := range vms {
		if v.Site != "" && siteRe.MatchString(v.Site) {
			s.add(v.Site)
		}
		if v.Role != "" && roleRe.MatchString(v.Role) {
			r.add(v.Role)
		}
	}
	for _, st := range stems {
		if t := strings.ToLower(st); siteRe.MatchString(t) {
			s.add(t)
		}
	}
	for _, g := range genericRoles {
		r.add(g)
	}
	return s.items, r.items
}

var stopWords = map[string]bool{
	"the": true, "of": true, "and": true, "for": true, "in": true, "on": true, "to": true,
	"a": true, "an": true, "www": true, "com": true, "net": true, "org": true,
}

var domainWordRe = regexp.MustCompile(`^[a-z0-9]{2,14}$`)

// buildDomainWords splits the website labels (and the AD domain labels and
// village stems) into lower-case DNS-safe words.
func buildDomainWords(labels []string, lab adLab, stems []string) []string {
	set := newSet()
	addLabel := func(l string) {
		for _, w := range strings.FieldsFunc(strings.ToLower(l), func(r rune) bool { return r == '-' || r == '_' || r == '.' }) {
			if domainWordRe.MatchString(w) && !stopWords[w] && !allDigits(w) {
				set.add(w)
			}
		}
	}
	for _, d := range lab.Domains {
		for _, p := range strings.Split(d.Name, ".")[:len(strings.Split(d.Name, "."))-1] {
			addLabel(p)
		}
	}
	for _, st := range stems {
		addLabel(st)
		addLabel(st + "gakure")
	}
	for _, l := range labels {
		addLabel(l)
	}
	return set.items
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

var (
	stemRe = regexp.MustCompile(`(?i)\b([a-z]{2,10})gakure\b`)
	landRe = regexp.MustCompile(`\bLand of ([A-Z][a-z]{2,11})\b`)
)

// stemFiles are scanned for hidden-village stems and lands.
var stemFiles = []string{charactersCSV, websitesCSV, rangeConfig, adConfigJSON, inboxesYML}

// villageStems returns the <x> of every "<x>gakure" in the FGNW content, most
// frequent first (ties alphabetical): konoha, suna, oto, kiri, ...
func villageStems(fsys fs.FS) []string {
	count := map[string]int{}
	for _, name := range stemFiles {
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			continue
		}
		for _, m := range stemRe.FindAllStringSubmatch(string(data), -1) {
			count[strings.ToLower(m[1])]++
		}
	}
	out := sortedKeys(count)
	sort.SliceStable(out, func(i, j int) bool { return count[out[i]] > count[out[j]] })
	return out
}

// lands returns the X of every "Land of X" in the AD data.
func lands(fsys fs.FS) []string {
	set := newSet()
	for _, name := range []string{charactersCSV, adConfigJSON} {
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			continue
		}
		var found []string
		for _, m := range landRe.FindAllStringSubmatch(string(data), -1) {
			found = append(found, m[1])
		}
		sort.Strings(found)
		for _, f := range found {
			set.add(f)
		}
	}
	return set.items
}

var placeRe = regexp.MustCompile(`^[A-Z][a-z]+(?: [A-Z][a-z]+)?$`)

// placeNames returns the named places of the characters' villages and
// departments: temples, forests, mountains, caves and castles.
func placeNames(chars []character, lab adLab) []string {
	set := newSet()
	try := func(raw string) {
		s, ok := foldASCII(strings.TrimSpace(parenRe.ReplaceAllString(raw, "")))
		if !ok || !placeRe.MatchString(s) {
			return
		}
		w := strings.Fields(s)
		switch last := w[len(w)-1]; {
		case len(w) == 2 && (last == "Temple" || last == "Forest" || last == "Mountain" || last == "Cave" || last == "Castle"):
			set.add(s)
		case len(w) == 2 && w[0] == "Mount":
			set.add(s)
		}
	}
	for _, c := range chars {
		try(c.Village)
		try(c.Department)
	}
	for _, d := range lab.Domains {
		for _, u := range d.Users {
			try(u.City)
		}
	}
	return set.items
}

// directions and place kinds are generic place-name parts, format not FGNW data.
var (
	placeDirections = []string{"North", "East", "South", "West", "Upper", "Lower", "Old", "New"}
	placeKinds      = []string{"Harbour", "Heights", "Junction", "Market", "Quarter", "Crossing", "Ridge", "Gate"}
)

func mustFormat(name string, items []string, re *regexp.Regexp) error {
	for _, it := range items {
		if !re.MatchString(it) {
			return fmt.Errorf("list %s: %q does not match %s", name, it, re)
		}
	}
	return nil
}
