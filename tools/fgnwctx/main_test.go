package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

const charactersFixture = `acdb_id,sAMAccountName,givenName,sn,displayName,gender,apparentAge,role,department,village,title,groups,manager,description,quote,all_quotes,quote_count
1,naruto.uzumaki,Naruto,Uzumaki,Naruto Uzumaki,Male,Teen,Protagonist,Hidden Leaf Village,Hidden Leaf Village,Hokage,Hidden Leaf Village|Uzumaki Clan,,"a ""quoted"", description",,,0
2,sakura.haruno,Sakura,Haruno,Sakura Haruno,Female,Teen,Supporting,Hidden Leaf Village,Hidden Leaf Village,Medical-nin,Hidden Leaf Village|Medical Corps,,d,,,0
3,tsunade,Tsunade,,Tsunade,Female,Adult,Supporting,Hidden Leaf Village,Hidden Leaf Village,Hokage (5th),Hidden Leaf Village|Senju Clan,,d,,,0
4,kido,Kidō,,Kidō,Male,Adult,Sub,Hidden Leaf Village,Hidden Leaf Village,ANBU,Hidden Leaf Village,,d,,,0
5,son.goku,Son Goku,,Son Goku,Male,Adult,Sub,Roshi,Born of Chakra,Four-Tailed Monkey,Tailed Beast Jinchuriki,,d,,,0
6,gamabunta,Gamabunta,,Gamabunta,Male,Adult,Sub,Mount Myoboku,Mount Myoboku,Boss Toad Summon,Toad Summons,,d,,,0
7,rock.lee,Rock,Lee,Rock Lee,Male,Teen,Supporting,Hidden Leaf Village,Hidden Leaf Village,Genin,Hidden Leaf Village,,d,,,0
8,ten.tails,Ten-Tails,,Ten-Tails,Male,Ageless,Antagonist,Otsutsuki Clan,Celestial Realm,Beast,Otsutsuki Clan,,d,,,0
9,a,A,,A,Male,Adult,Sub,Hidden Cloud Village,Hidden Cloud Village,Raikage,Hidden Cloud Village,,d,,,0
10,kimimaro,Kimimaro,,Kimimaro,Male,Teen,Sub,Sound Village,Hidden Sound Village,Sound Five,Kaguya Clan|Sound Village,,d,,,0
11,gaara,Gaara,,Gaara,Male,Teen,Supporting,Hidden Sand Village,Hidden Sand Village,Kazekage,Hidden Sand Village,,d,,,0
12,tenten,TenTen,,TenTen,Female,Teen,Supporting,Hidden Leaf Village,Hidden Leaf Village,Chunin,Hidden Leaf Village,,d,,,0
13,fire.daimyo,Fire,Daimyo,Fire Daimyo,Male,Adult,Sub,Land of Fire,Land of Fire,Daimyo,Land of Fire,,d,,,0
14,konohamaru.sarutobi,Konohamaru,Sarutobi,Konohamaru Sarutobi,Male,Child,Supporting,Hidden Leaf Village,Hidden Leaf Village,Genin,Hidden Leaf Village|Sarutobi Clan,,d,,,0
15,ryuchi,Ryūzetsu,,Ryūzetsu,Female,Adult,Sub,Ryūchi Cave,Ryuchi Cave,Sage,Hidden Leaf Village,,d,,,0
`

const adConfigFixture = `{"lab": {
  "hosts": {
    "dc02": {"hostname": "konoha-dc1", "type": "dc", "domain": "konohagakure.fire.ninja"},
    "dc06": {"hostname": "akatsuki-dc1", "type": "dc", "domain": "akatsuki.dark"}
  },
  "domains": {
    "konohagakure.fire.ninja": {
      "dc": "dc02", "netbios_name": "KONOHA",
      "organisation_units": {"Kage Office": {}, "Medical Wing": {}},
      "groups": {"universal": {}, "global": {"Hokage": {}, "Uchiha Clan": {}}},
      "users": {
        "naruto.uzumaki": {"firstname": "Naruto", "surname": "Uzumaki", "city": "Hidden Leaf Village", "groups": ["Hokage"]},
        "shizune": {"firstname": "Shizune", "surname": "Shizune", "city": "Hidden Leaf Village", "groups": []},
        "mecha.naruto": {"firstname": "Mecha", "surname": "Naruto", "city": "Hidden Leaf Village", "groups": []},
        "udon": {"firstname": "Udon", "surname": "Ise", "city": "Hidden Leaf Village", "groups": []}
      }
    },
    "akatsuki.dark": {
      "dc": "dc06", "netbios_name": "AKATSUKI",
      "organisation_units": {"Pairs": {}},
      "groups": {"global": {"Akatsuki": {}}},
      "users": {
        "pain": {"firstname": "Pain", "surname": "Dawn", "city": "Akatsuki", "groups": []},
        "deidara": {"firstname": "Deidara", "surname": "Dawn", "city": "Akatsuki", "groups": []}
      }
    }
  }}}`

const rangeFixture = `ludus:
  - vm_name: "{{ range_id }}-fire-dc1"
    force_ip: true
    hostname: "{{ range_id }}-fire-dc1"
    vlan: 10
    ip_last_octet: 15
  - vm_name: "{{ range_id }}-konoha-ws1"
    hostname: "{{ range_id }}-konoha-ws1"
    vlan: 10
    ip_last_octet: 21
  - vm_name: "{{ range_id }}-konoha-mail"
    hostname: "{{ range_id }}-konoha-mail"
    vlan: 10
  - vm_name: "{{ range_id }}-akatsuki-ws2"
    hostname: "{{ range_id }}-akatsuki-ws2"
    vlan: 87
  - vm_name: "{{ range_id }}-kali"
    hostname: "{{ range_id }}-kali"
    vlan: 99
`

const websitesFixture = `village,url,description,category
All Villages,www.shinobi-world-news.com,News,news
Hidden Leaf Village,https://www.ichiraku-ramen.leaf/menu,Ramen,shop
Hidden Mist Village,kirigakure-portal.mist,Portal,portal
All Villages,www.The-End-of-It.org,x,fansite
`

const ninjutsuFixture = `Naruto Uzumaki
Rasengan
Chidori (Lightning Blade)
Shadow Clone Jutsu (Kage Bunshin no Jutsu)
Sage Mode
Gaara
Iron Sand World Order
Reanimation Jutsu
Nine-Tails Chakra Mode
`

func fixtureFS() fstest.MapFS {
	return fstest.MapFS{
		charactersCSV:  {Data: []byte(charactersFixture)},
		adConfigJSON:   {Data: []byte(adConfigFixture)},
		rangeConfig:    {Data: []byte(rangeFixture)},
		websitesCSV:    {Data: []byte(websitesFixture)},
		ninjutsuTXT:    {Data: []byte(ninjutsuFixture)},
		inboxesYML:     {Data: []byte("- from_address: intel@konoha-portal.leaf\n- from_address: naruto.uzumaki@konohagakure.fire.ninja\n")},
		creditsMD:      {Data: []byte("Author/Creator: Masashi Kishimoto\n")},
		"unrelated.md": {Data: []byte("not read")},
	}
}

// the pools are small; the fixture is about the rules, not the size
func lenientOptions() options { return options{TLD: "example", Commit: "abc123"} }

func buildFixture(t *testing.T) *contextFile {
	t.Helper()
	fsys := fixtureFS()
	// The fixture is small: lift the minimum pool sizes for the test.
	saved := minPool
	minPool = map[string]int{}
	t.Cleanup(func() { minPool = saved })
	c, err := build(fsys, lenientOptions())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func contains(list []string, items ...string) bool {
	for _, it := range items {
		if !slices.Contains(list, it) {
			return false
		}
	}
	return true
}

func TestNamePools(t *testing.T) {
	c := buildFixture(t)
	l := c.Lists
	for _, want := range []string{"Naruto", "Sakura", "Tsunade", "Kido", "Tenten", "Kimimaro", "Gaara", "Konohamaru", "Ryuzetsu", "Shizune", "Udon", "Deidara"} {
		if !contains(l.FirstNames, want) {
			t.Errorf("first names lack %q: %v", want, l.FirstNames)
		}
	}
	for _, bad := range []string{"Son", "Goku", "Gamabunta", "Rock", "Pain", "Fire", "Mecha", "A", "Ten-Tails", "Kidō"} {
		if contains(l.FirstNames, bad) {
			t.Errorf("first names must not contain %q (multi-word, non-person, descriptor, too short or non-ASCII)", bad)
		}
	}
	for _, want := range []string{"Uzumaki", "Haruno", "Lee", "Ise", "Senju", "Kaguya", "Otsutsuki", "Uchiha", "Sarutobi"} {
		if !contains(l.LastNames, want) {
			t.Errorf("last names lack %q: %v", want, l.LastNames)
		}
	}
	for _, bad := range []string{"Naruto", "Shizune", "Dawn", "Daimyo", "Gaara"} {
		if contains(l.LastNames, bad) {
			t.Errorf("last names must not contain %q (a given name, the character's own name, a placeholder or a title)", bad)
		}
	}
	// The clan name Kaguya is a surname although a character is also called Kaguya.
}

func TestEveryPoolItemIsInTheCategoryFormat(t *testing.T) {
	c := buildFixture(t)
	rs := loadRuleset(t)
	if err := checkFormats(c.Lists, rs.ListFormats); err != nil {
		t.Fatal(err)
	}
}

type rulesetFile struct {
	ListFormats map[string]string `json:"list_formats"`
}

func loadRuleset(t *testing.T) rulesetFile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "core", "ruleset.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rs rulesetFile
	if err := json.Unmarshal(data, &rs); err != nil {
		t.Fatal(err)
	}
	if len(rs.ListFormats) == 0 {
		t.Fatal("ruleset has no list_formats")
	}
	return rs
}

func TestOtherPools(t *testing.T) {
	c := buildFixture(t)
	l := c.Lists
	if !contains(l.OrgNames, "Hidden Leaf Village", "Uzumaki Clan", "Kage Office", "Medical Wing", "Akatsuki", "Hidden Sound Village") {
		t.Errorf("org names: %v", l.OrgNames)
	}
	if contains(l.OrgNames, "Pairs", "Land of Fire") {
		t.Errorf("departments and lands are not organisations: %v", l.OrgNames)
	}
	if l.OrgNames[0] != "Hidden Leaf Village" || !strings.HasSuffix(l.OrgNames[1], " Village") && !strings.HasSuffix(l.OrgNames[1], " Clan") {
		t.Errorf("villages and clans come first: %v", l.OrgNames)
	}
	if !contains(l.Codenames, "Rasengan", "Chidori", "Kage", "Bunshin") {
		t.Errorf("codenames: %v", l.Codenames)
	}
	for _, bad := range []string{"Gaara", "Naruto", "Sage", "Mode", "Jutsu", "Lightning", "Iron", "Nine", "Reanimation", "Shadow"} {
		if contains(l.Codenames, bad) {
			t.Errorf("codenames must not contain %q (a character, an English word or generic)", bad)
		}
	}
	if !contains(l.HostSites, "fire", "konoha", "akatsuki", "kiri") || !contains(l.HostRoles, "dc", "ws", "mail", "srv", "db") {
		t.Errorf("host pools: %v %v", l.HostSites, l.HostRoles)
	}
	if contains(l.HostSites, "kali") {
		t.Errorf("VMs without a <site>-<role> name are not sites: %v", l.HostSites)
	}
	if !contains(l.DomainWords, "shinobi", "world", "news", "ichiraku", "ramen", "kirigakure", "portal", "konohagakure") {
		t.Errorf("domain words: %v", l.DomainWords)
	}
	if contains(l.DomainWords, "the", "of", "it", "www") {
		t.Errorf("stop words leaked into domain words: %v", l.DomainWords)
	}
	if !contains(l.PlaceStems, "Konoha", "Kiri") || !contains(l.PlaceLands, "Fire") || !contains(l.PlaceNames, "Ryuchi Cave", "Mount Myoboku") {
		t.Errorf("places: %v %v %v", l.PlaceStems, l.PlaceLands, l.PlaceNames)
	}
}

func TestTemplatesUseTheReservedTLD(t *testing.T) {
	c := buildFixture(t)
	l := c.Lists
	for _, tmpl := range append(append(append([]string{}, l.DomainRootTemplates...), l.MailDomainTemplates...), l.URLTemplates...) {
		if !strings.Contains(tmpl, ".example") {
			t.Errorf("template %q is not under the reserved .example TLD", tmpl)
		}
	}
	for _, d := range c.Profile.OtherDomains {
		if !strings.HasSuffix(d, ".example") {
			t.Errorf("profile domain %q is not under .example (FGNW's .ninja is a real gTLD)", d)
		}
	}
	for name, fqdn := range c.Profile.Systems {
		if !strings.HasSuffix(fqdn, ".example") || !strings.HasPrefix(fqdn, name+".") {
			t.Errorf("system %s = %q", name, fqdn)
		}
	}
}

func TestProfile(t *testing.T) {
	c := buildFixture(t)
	p := c.Profile
	if p.Company != "Ta-dah Holdings" || p.PrimaryDomain != "tadah.example" {
		t.Errorf("company identity changed: %+v", p)
	}
	if p.ADDomain != "KONOHAGAKURE.FIRE.EXAMPLE" {
		t.Errorf("ad_domain = %q", p.ADDomain)
	}
	if !contains(p.Subsidiaries, "Hidden Leaf Village", "Akatsuki") {
		t.Errorf("subsidiaries: %v", p.Subsidiaries)
	}
	if got := p.Networks["konoha"]; got != "198.18.10.0/24" {
		t.Errorf("networks: %v", p.Networks)
	}
	if _, ok := p.Networks["kali"]; ok {
		t.Errorf("a VM without a site has no network entry: %v", p.Networks)
	}
	var naruto *staffMember
	for i := range p.Staff {
		if p.Staff[i].Login == "naruto.uzumaki" {
			naruto = &p.Staff[i]
		}
		// Every staff member is a valid pin: a name in the pools.
		first, last, _ := strings.Cut(p.Staff[i].Name, " ")
		if !slices.Contains(c.Lists.FirstNames, first) || !slices.Contains(c.Lists.LastNames, last) {
			t.Errorf("staff %q is not built from the name pools", p.Staff[i].Name)
		}
	}
	if naruto == nil || naruto.Email != "naruto.uzumaki@konohagakure.fire.example" || naruto.Title != "Hokage" {
		t.Errorf("staff entry: %+v", naruto)
	}
	if c.Source.Commit != "abc123" || !strings.Contains(c.Source.Attribution, "Kishimoto") || c.Source.Repository != "Get-Sybers/FGNW" {
		t.Errorf("source: %+v", c.Source)
	}
}

func TestOutputIsDeterministic(t *testing.T) {
	a, b := buildFixture(t), buildFixture(t)
	x, err1 := render(a)
	y, err2 := render(b)
	if err1 != nil || err2 != nil || !bytes.Equal(x, y) {
		t.Fatal("two builds of the same FGNW tree differ")
	}
	if !json.Valid(x) || !bytes.HasSuffix(x, []byte("}\n")) {
		t.Fatal("output is not a JSON document ending in a newline")
	}
}

func TestRejectsUnreservedTLD(t *testing.T) {
	for _, tld := range []string{"com", "ninja", "", "localhost"} {
		if _, err := build(fixtureFS(), options{TLD: tld, Commit: "x"}); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Errorf("tld %q: want a reserved-TLD error, got %v", tld, err)
		}
	}
	for _, tld := range []string{"example", "test", "invalid"} {
		saved := minPool
		minPool = map[string]int{}
		_, err := build(fixtureFS(), options{TLD: tld, Commit: "x"})
		minPool = saved
		if err != nil {
			t.Errorf("tld %q: %v", tld, err)
		}
	}
}

func TestMissingFilesAndThinDataFail(t *testing.T) {
	for _, name := range []string{charactersCSV, adConfigJSON, rangeConfig, websitesCSV, ninjutsuTXT, inboxesYML, creditsMD} {
		fsys := fixtureFS()
		delete(fsys, name)
		saved := minPool
		minPool = map[string]int{}
		_, err := build(fsys, lenientOptions())
		minPool = saved
		if err == nil || !strings.Contains(err.Error(), filepath.Base(name)) && !strings.Contains(err.Error(), name) {
			t.Errorf("without %s: want an error naming the file, got %v", name, err)
		}
	}
	if _, err := build(fixtureFS(), lenientOptions()); err == nil || !strings.Contains(err.Error(), "need at least") {
		t.Errorf("a thin FGNW must fail the minimum pool sizes, got %v", err)
	}
	fsys := fixtureFS()
	fsys[creditsMD] = &fstest.MapFile{Data: []byte("someone else")}
	saved := minPool
	minPool = map[string]int{}
	_, err := build(fsys, lenientOptions())
	minPool = saved
	if err == nil || !strings.Contains(err.Error(), "credits") {
		t.Errorf("without the credit to the creator the build must stop, got %v", err)
	}
}

func TestListFormatsAreEnforced(t *testing.T) {
	saved := minPool
	minPool = map[string]int{}
	defer func() { minPool = saved }()
	opt := lenientOptions()
	opt.ListFormats = map[string]string{"first_names": `^[A-Z][a-z]{2,4}$`}
	_, err := build(fixtureFS(), opt)
	if err == nil || !strings.Contains(err.Error(), "first_names") || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("want an error naming the list and the format it breaks, got %v", err)
	}
}

func TestCapNames(t *testing.T) {
	var first, last []string
	for n := 3; n <= 12; n++ {
		first = append(first, strings.Repeat("a", n))
		last = append(last, strings.Repeat("b", n))
	}
	f, l := capNames(first, last, 20)
	if longest(f)+1+longest(l) > 20 {
		t.Fatalf("first.last can be %d characters", longest(f)+1+longest(l))
	}
	// no other split of the 19 characters leaves more pairs
	best := len(f) * len(l)
	for fc := 3; fc <= 15; fc++ {
		nf, nl := 0, 0
		for _, s := range first {
			if len(s) <= fc {
				nf++
			}
		}
		for _, s := range last {
			if len(s) <= 19-fc {
				nl++
			}
		}
		if nf*nl > best {
			t.Errorf("split %d/%d leaves %d pairs, more than the chosen %d", fc, 19-fc, nf*nl, best)
		}
	}
}

func longest(list []string) int {
	n := 0
	for _, s := range list {
		n = max(n, len(s))
	}
	return n
}

func TestFoldAndNameToken(t *testing.T) {
	for in, want := range map[string]string{"Kidō": "Kido", "Ryūzetsu": "Ryuzetsu", "José": "Jose", "TenTen": "Tenten", "NARUTO": "Naruto", "  sai ": "Sai"} {
		if got, ok := nameToken(in); !ok || got != want {
			t.Errorf("nameToken(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"A", "Al", "Son Goku", "Ten-Tails", "O'Neil", "R2D2", "", "Zoë1", "名前", "Abcdefghijklm"} {
		if got, ok := nameToken(in); ok {
			t.Errorf("nameToken(%q) = %q, want rejection", in, got)
		}
	}
}

func TestRomaji(t *testing.T) {
	for _, w := range []string{"rasengan", "chidori", "amaterasu", "tsukuyomi", "kawarimi", "hiraishin", "goukakyuu", "kagutsuchi", "shunshin", "kuchiyose", "bunshin", "sabaku"} {
		if !romajiRe.MatchString(w) {
			t.Errorf("%s should be romaji", w)
		}
	}
	for _, w := range []string{"lightning", "reanimation", "universal", "release", "shadow", "original", "technique", "flames", "blade", "wound"} {
		if romajiRe.MatchString(w) {
			t.Errorf("%s should not be romaji", w)
		}
	}
}

func TestTranslit(t *testing.T) {
	for in, want := range map[string]string{
		"fire.ninja":              "fire.example",
		"konohagakure.fire.ninja": "konohagakure.fire.example",
		"akatsuki.dark":           "akatsuki.example",
		"Konoha-Portal.LEAF":      "konoha-portal.example",
	} {
		if got := translit(in, "example"); got != want {
			t.Errorf("translit(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestCommittedContextIsWhatTheGeneratorProduces regenerates the context from a
// real FGNW checkout and requires it to equal core/context/tadah.json. It runs
// when FGNW_DIR points at a checkout (CI has none).
func TestCommittedContextIsWhatTheGeneratorProduces(t *testing.T) {
	dir := os.Getenv("FGNW_DIR")
	if dir == "" {
		t.Skip("set FGNW_DIR to an FGNW checkout to check that core/context/tadah.json is up to date")
	}
	committed, err := os.ReadFile(filepath.Join("..", "..", "core", "context", "tadah.json"))
	if err != nil {
		t.Fatal(err)
	}
	var head struct {
		Source struct {
			Commit string `json:"commit"`
		} `json:"source"`
	}
	if err := json.Unmarshal(committed, &head); err != nil {
		t.Fatal(err)
	}
	opt := options{TLD: "example", Commit: head.Source.Commit, ListFormats: loadRuleset(t).ListFormats}
	c, err := build(os.DirFS(dir), opt)
	if err != nil {
		t.Fatal(err)
	}
	got, err := render(c)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, committed) {
		t.Fatal("core/context/tadah.json is not what tools/fgnwctx produces from this FGNW checkout; regenerate it: go run ./tools/fgnwctx --fgnw $FGNW_DIR")
	}
	var fmtRe = regexp.MustCompile(`^[A-Z][a-z]{2,9}$`)
	for _, n := range c.Lists.FirstNames {
		if !fmtRe.MatchString(n) {
			t.Fatalf("first name %q", n)
		}
	}
}
