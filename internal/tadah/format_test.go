package tadah

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// testKey is the workspace key of the tests, so a failure is reproducible.
var testKey = strings.Repeat("0123456789abcdef", 4)

// testWS creates a workspace with an optional config and terms.json.
func testWS(t *testing.T, config obj, terms string) (*Workspace, string) {
	t.Helper()
	t.Setenv("TADAH_CORE", "")
	dir := t.TempDir()
	var out, errb bytes.Buffer
	if code := Run([]string{"--workspace", dir, "init"}, &out, &errb); code != 0 {
		t.Fatalf("init: exit %d: %s", code, errb.String())
	}
	if err := os.WriteFile(filepath.Join(dir, "key"), []byte(testKey+"\n"), 0o666); err != nil {
		t.Fatal(err)
	}
	if config != nil {
		writeJSON(filepath.Join(dir, "config.json"), config)
	}
	if terms != "" {
		if err := os.WriteFile(filepath.Join(dir, "terms.json"), []byte(terms), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	return newWorkspace(dir, io.Discard, io.Discard), dir
}

// testWorkspace is testWS plus the embedded core loaded with it.
func testWorkspace(t *testing.T, config obj, terms string) (*Core, *Workspace, string) {
	t.Helper()
	ws, dir := testWS(t, config, terms)
	return loadCore(findCore(""), ws), ws, dir
}

// failure runs f and returns the message of the tadah error it panics with, or "".
func failure(f func()) (msg string) {
	defer func() {
		if r := recover(); r != nil {
			switch e := r.(type) {
			case tadahError:
				msg = e.msg
			default:
				msg = fmt.Sprint(r)
			}
		}
	}()
	f()
	return ""
}

func TestEveryEnabledCategoryDeclaresAFormat(t *testing.T) {
	core, _, _ := testWorkspace(t, nil, "")
	for name, c := range core.categories {
		if c.enabled && c.format == nil {
			t.Errorf("category %s has no format: every substitute must declare the format it is in (SPEC §3.2)", name)
		}
	}
}

// ---------------------------------------------------------------------------
// sampling every category

func luhnNumber(prefix string, n int, seed int) string {
	digits := []byte(prefix)
	for len(digits) < n-1 {
		digits = append(digits, byte('0'+(seed*7+len(digits)*13)%10))
	}
	return string(digits) + string('0'+luhnDigit(digits))
}

func sampleKey(cat string, i int) string {
	n := fmt.Sprintf("%05d", i)
	switch cat {
	case "aws_access_key_id":
		return "AKIA" + strings.ToUpper(fmt.Sprintf("%016x", uint64(i)*2654435761))
	case "aws_secret_access_key":
		return strings.Repeat("aB3/+", 8)[:35] + n
	case "github_token":
		if i%2 == 1 { // fine-grained token: github_pat_ + 22 + _ + 59
			return "github_pat_" + strings.Repeat("aB3", 8)[:17] + n + "_" + strings.Repeat("xY9", 20)[:59]
		}
		return "ghp_" + strings.Repeat("aB3", 12)[:31] + n // 36
	case "slack_token":
		return "xoxb-1234567890-" + n
	case "stripe_key":
		return "sk_live_" + strings.Repeat("aB3", 8)[:19] + n
	case "google_api_key":
		return "AIza" + strings.Repeat("aB3_-", 6) + n // 35
	case "api_key":
		switch i % 3 {
		case 0:
			return "sk-ant-" + strings.Repeat("aB3_-", 4) + n
		case 1:
			return "dapi" + fmt.Sprintf("%032x", uint64(i)*2654435761) // hex stays hex
		}
		return "hf_" + strings.Repeat("aB3", 10) + n
	case "jwt_signature":
		return "c2lnbmF0dXJl" + n
	case "guid":
		return fmt.Sprintf("6f1d2c3b-4a5e-4f60-8b7c-%012x", uint64(i)*2654435761)
	case "private_key":
		return strings.Repeat("MIIEvQIBADANBgkqhkiG9w0BAQEF", 3) + n + "=="
	case "jwt":
		return "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0." + n + "sigsigsig"
	case "password":
		return "Pa55-w0rd!" + n
	case "bearer_token":
		return "abcdef0123456789abcd" + n
	case "url":
		return "https://real" + n + ".com/x"
	case "email":
		return fmt.Sprintf("user%s@real%d.com", n, i%5)
	case "aws_account_id":
		return fmt.Sprintf("%012d", 100000000000+i)
	case "domain":
		return fmt.Sprintf("app%s.corp.real%d.com", n, i%40)
	case "ipv4":
		return fmt.Sprintf("10.%d.%d.%d", (i/65536)%256, (i/256)%256, i%256)
	case "mac":
		return fmt.Sprintf("aa:bb:cc:%02x:%02x:%02x", (i/65536)%256, (i/256)%256, i%256)
	case "credit_card":
		switch i % 3 {
		case 0:
			return luhnNumber("4", 16, i)
		case 1:
			return luhnNumber("37", 15, i)
		}
		return luhnNumber("5", 19, i)
	case "phone":
		return fmt.Sprintf("0412%06d", i)
	default: // person, username, org, project, hostname, location, custom, tenant_label, mail_domain
		return fmt.Sprintf("real%s value", n)
	}
}

// samples is how many real values of each category are mapped; categories
// whose generator space is smaller get fewer.
const samples = 1500

var fewerSamples = map[string]int{"location": 600, "org": 600, "project": 800, "mail_domain": 200}

func TestSampledFakesAreInFormat(t *testing.T) {
	for _, key := range []string{strings.Repeat("0123456789abcdef", 4), strings.Repeat("f", 64), strings.Repeat("a5", 32)} {
		testKey = key
		t.Run(key[:8], sampledFakesAreInFormat)
	}
	testKey = strings.Repeat("0123456789abcdef", 4)
}

func sampledFakesAreInFormat(t *testing.T) {
	core, ws, _ := testWorkspace(t, nil, "")
	m := newMapper(core, ws)
	rec := &mapRecord{path: []byte("f")}
	fakes := map[string][]string{}
	for _, name := range sortedKeys(core.categories) {
		c := core.categories[name]
		if !c.enabled {
			continue
		}
		count := samples
		if n, ok := fewerSamples[name]; ok {
			count = n
		}
		for i := 0; i < count; i++ {
			raw := sampleKey(name, i)
			key := m.keyFor(name, []byte(raw))
			var e *entity
			if msg := failure(func() { e = m.entity(name, key, rec) }); msg != "" {
				t.Fatalf("category %s, value %q: %s", name, raw, msg)
			}
			if e == nil {
				continue
			}
			if e.fake == key {
				t.Errorf("category %s: fake equals the real value %q", name, key)
			}
			fakes[name] = append(fakes[name], e.fake)
		}
		if len(fakes[name]) == 0 {
			t.Errorf("category %s produced no fakes", name)
		}
	}

	t.Run("dns", func(t *testing.T) {
		label := regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
		for _, f := range fakes["domain"] {
			if len(f) > 253 || !strings.HasSuffix(f, ".example") {
				t.Errorf("domain %q: too long or not under the reserved .example TLD", f)
			}
			for _, l := range strings.Split(f, ".") {
				if !label.MatchString(l) {
					t.Errorf("domain %q: label %q is not a valid DNS label", f, l)
				}
			}
		}
		for _, f := range fakes["email"] {
			local, dom, ok := strings.Cut(f, "@")
			if !ok || len(local) > 64 || len(f) > 254 || !strings.HasSuffix(dom, ".example") {
				t.Errorf("email %q: bad shape, too long, or not on a reserved domain", f)
			}
			for _, l := range strings.Split(dom, ".") {
				if !label.MatchString(l) {
					t.Errorf("email %q: domain label %q is not valid", f, l)
				}
			}
		}
		for _, f := range fakes["hostname"] {
			if len(f) > 15 || strings.Trim(f, "0123456789") == "" {
				t.Errorf("hostname %q: longer than 15 characters (NetBIOS) or all digits", f)
			}
		}
		for _, f := range fakes["tenant_label"] {
			if len(f) > 63 {
				t.Errorf("tenant label %q is longer than 63", f)
			}
		}
	})

	t.Run("logins", func(t *testing.T) {
		login := regexp.MustCompile(`^[a-z]+(\.[a-z]+)?$`)
		for _, f := range fakes["username"] {
			first, last, _ := strings.Cut(f, " ")
			for _, form := range []string{personForm(f, "john.smith"), personForm(f, "jsmith"), lowerStr(first + last)} {
				if len(form) > 20 || !login.MatchString(form) {
					t.Errorf("username %q: login form %q is longer than 20 (sAMAccountName) or not lower-case letters", f, form)
				}
			}
			if len(f) > 20 {
				t.Errorf("username %q is longer than 20 characters", f)
			}
		}
	})

	t.Run("reserved ranges", func(t *testing.T) {
		for _, f := range fakes["ipv4"] {
			if !strings.HasPrefix(f, "198.18.") && !strings.HasPrefix(f, "198.19.") {
				t.Errorf("ipv4 %q is outside the RFC 2544 range 198.18.0.0/15", f)
			}
		}
		for _, f := range fakes["phone"] {
			if !regexp.MustCompile(`^(\+1 202-555-01[0-9]{2}|\+44 20 7946 0[0-9]{3}|\+44 7700 900[0-9]{3})$`).MatchString(f) {
				t.Errorf("phone %q is not in a number range reserved for fiction", f)
			}
		}
		for _, f := range fakes["aws_account_id"] {
			if !strings.HasPrefix(f, "11112222") {
				t.Errorf("aws account id %q is outside the 11112222xxxx range", f)
			}
		}
	})

	t.Run("cards", func(t *testing.T) {
		for _, f := range fakes["credit_card"] {
			if !luhnValid([]byte(f)) {
				t.Errorf("card %q fails the Luhn check", f)
			}
			switch len(f) {
			case 15:
				if !strings.HasPrefix(f, "37") {
					t.Errorf("15-digit card %q is not in the American Express range", f)
				}
			case 16:
				if !strings.HasPrefix(f, "400000") {
					t.Errorf("16-digit card %q is not in the 400000 test range", f)
				}
			}
		}
	})

	t.Run("shape", func(t *testing.T) {
		// A secret keeps the character classes and length of the value it replaces.
		for i, f := range fakes["password"] {
			real := sampleKey("password", i)
			if len(f) != len(real) {
				t.Fatalf("password fake %q: length differs from %q", f, real)
			}
			for j := 0; j < len(real); j++ {
				if classOf(real[j]) != classOf(f[j]) {
					t.Errorf("password fake %q: character class differs from %q at %d", f, real, j)
					break
				}
			}
		}
	})
}

func classOf(c byte) byte {
	switch {
	case c >= 'a' && c <= 'z':
		return 'a'
	case c >= 'A' && c <= 'Z':
		return 'A'
	case c >= '0' && c <= '9':
		return '0'
	}
	return c
}

// TestWholeTemplateSpacesAreInFormat renders every template of a category (or,
// above 60,000, an even sample) and checks each result against the format.
func TestWholeTemplateSpacesAreInFormat(t *testing.T) {
	core, _, _ := testWorkspace(t, nil, "")
	for _, name := range sortedKeys(core.categories) {
		c := core.categories[name]
		g := c.generator
		if !c.enabled || getStr(g, "type", "") != "template" {
			continue
		}
		ts := core.tset(getStr(g, "templates", ""))
		step := uint64(1)
		if ts.size > 60000 {
			step = ts.size/60000 + 1
		}
		n := 0
		for i := uint64(0); i < ts.size; i += step {
			f := ts.render(i)
			switch getStr(g, "case", "none") {
			case "lower":
				f = lowerStr(f)
			case "upper":
				f = upperStr(f)
			}
			if c.format != nil && !c.format.MatchString(f) {
				t.Fatalf("category %s: template result %q (index %d of %d) does not match %s", name, f, i, ts.size, c.format)
			}
			if c.maxLen > 0 && len(f) > c.maxLen {
				t.Fatalf("category %s: template result %q is longer than max_length %d", name, f, c.maxLen)
			}
			n++
		}
		if n == 0 {
			t.Errorf("category %s: empty template space", name)
		}
	}
}

func TestWholePersonSpaceIsInFormat(t *testing.T) {
	core, _, _ := testWorkspace(t, nil, "")
	login := regexp.MustCompile(`^[a-z]+(\.[a-z]+)?$`)
	for _, cat := range []string{"person", "username"} {
		c := core.categories[cat]
		first, last := core.blist(getStr(c.generator, "first", "")), core.blist(getStr(c.generator, "last", ""))
		for _, f := range first {
			for _, l := range last {
				fake := f + " " + l
				if !c.format.MatchString(fake) || (c.maxLen > 0 && len(fake) > c.maxLen) {
					t.Fatalf("category %s: %q is not in format", cat, fake)
				}
				for _, s := range []string{"john smith", "John Smith", "Smith, John", "john.smith", "john_smith", "jsmith", "JohnSmith", "JOHN.SMITH"} {
					got := personForm(fake, s)
					if strings.Contains(got, "..") || strings.HasPrefix(got, ".") || got == "" {
						t.Fatalf("personForm(%q, %q) = %q", fake, s, got)
					}
				}
				if cat == "username" {
					for _, form := range []string{personForm(fake, "a.b"), personForm(fake, "ab"), personForm(fake, "a_b")} {
						if len(form) > 20 || !login.MatchString(strings.ReplaceAll(form, "_", ".")) {
							t.Fatalf("username %q: login form %q is longer than 20 or not lower-case", fake, form)
						}
					}
				}
			}
		}
	}
}

// TestRecognisedFakesRescanClean: a fake of a category the ruleset detects must be
// recognised as a fake on a re-scan (kept by its category's rules), so
// anonymised output is stable without the vault that produced it.
func TestRecognisedFakesRescanClean(t *testing.T) {
	core, ws, _ := testWorkspace(t, nil, "")
	m := newMapper(core, ws)
	rec := &mapRecord{path: []byte("f")}
	for _, name := range []string{"email", "ipv4", "phone", "credit_card", "aws_account_id", "domain"} {
		for i := 0; i < 200; i++ {
			raw := sampleKey(name, i)
			e := m.entity(name, m.keyFor(name, []byte(raw)), rec)
			if e == nil {
				continue
			}
			fake := m.render(name, e, raw)
			var text string
			switch name {
			case "aws_account_id":
				text = "aws_account_id = " + fake // detectable only with its context
			case "domain":
				text = "host " + fake + " is up"
			default:
				text = "value: " + fake + " end"
			}
			if got := scanFile(core, []byte(text), nil, map[string]bool{}, nil); len(got) != 0 {
				t.Errorf("category %s: re-scanning fake %q (rendered from %q) finds %q as %s", name, fake, raw, got[0].value, got[0].cat)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// violations fail loudly

func copyContext(t *testing.T, edit func(lists map[string]any)) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "core", "context", "tadah.json"))
	if err != nil {
		t.Fatal(err)
	}
	var ctx map[string]any
	if err := json.Unmarshal(data, &ctx); err != nil {
		t.Fatal(err)
	}
	edit(ctx["lists"].(map[string]any))
	path := filepath.Join(t.TempDir(), "ctx.json")
	writeJSON(path, ctx)
	return path
}

func TestContextThatBreaksAListFormatIsRejected(t *testing.T) {
	path := copyContext(t, func(l map[string]any) {
		l["first_names"] = append(l["first_names"].([]any), "Kidō")
	})
	ws, _ := testWS(t, obj{"context": path}, "")
	msg := failure(func() { loadCore(findCore(""), ws) })
	if !strings.Contains(msg, "context list 'first_names'") || !strings.Contains(msg, "Kidō") || !strings.Contains(msg, "list_formats") {
		t.Fatalf("want a list_formats error naming the list and item, got %q", msg)
	}
}

func TestContextThatCouldMakeALongLoginIsRejected(t *testing.T) {
	// Each list is valid on its own (3 to 10 letters), but a 10-letter first
	// name and a 10-letter last name make a 21-character login.
	path := copyContext(t, func(l map[string]any) {
		l["first_names"] = append(l["first_names"].([]any), "Abcdefghij")
		l["last_names"] = append(l["last_names"].([]any), "Abcdefghij")
	})
	ws, _ := testWS(t, obj{"context": path}, "")
	msg := failure(func() { loadCore(findCore(""), ws) })
	if !strings.Contains(msg, "category username") || !strings.Contains(msg, "max_length 20") {
		t.Fatalf("want a max_length error for username, got %q", msg)
	}
}

func TestContextThatCouldMakeALongHostnameIsRejected(t *testing.T) {
	ws, _ := testWS(t, obj{"categories": obj{"hostname": obj{"max_length": float64(12)}}}, "")
	msg := failure(func() { loadCore(findCore(""), ws) })
	if !strings.Contains(msg, "category hostname") || !strings.Contains(msg, "max_length 12") {
		t.Fatalf("want a max_length error for hostname, got %q", msg)
	}
}

func TestPinnedFakeOutOfFormatIsRejected(t *testing.T) {
	core, ws, _ := testWorkspace(t, nil, `{"terms":[{"category":"hostname","values":["prdsql01"],"fake":"Not A Host!"}]}`)
	msg := failure(func() { newMapper(core, ws).run() })
	if !strings.Contains(msg, "pinned fake") || !strings.Contains(msg, "hostname") || !strings.Contains(msg, "does not match") {
		t.Fatalf("want a pinned-fake format error, got %q", msg)
	}
	// ... while an in-format pin is accepted.
	core, ws, _ = testWorkspace(t, nil, `{"terms":[{"category":"hostname","values":["prdsql01"],"fake":"konoha-db01"}]}`)
	if msg := failure(func() { newMapper(core, ws).run() }); msg != "" {
		t.Fatalf("in-format pin rejected: %s", msg)
	}
}

func TestFormatOverrideIsPerWorkspace(t *testing.T) {
	// A format nothing can satisfy: generation fails and says which override to use.
	core, ws, _ := testWorkspace(t, obj{"categories": obj{"person": obj{"format": "^X$"}}}, "")
	m := newMapper(core, ws)
	msg := failure(func() { m.entity("person", "john smith", &mapRecord{path: []byte("f")}) })
	if !strings.Contains(msg, "generated fake") || !strings.Contains(msg, "person") || !strings.Contains(msg, "workspace config.json") {
		t.Fatalf("want an actionable format error, got %q", msg)
	}
	// An unanchored format is refused when the core is loaded.
	ws2, _ := testWS(t, obj{"categories": obj{"person": obj{"format": "[A-Z]"}}}, "")
	msg = failure(func() { loadCore(findCore(""), ws2) })
	if !strings.Contains(msg, "must start with ^ and end with $") {
		t.Fatalf("want an anchoring error, got %q", msg)
	}
}

func TestCanaryValueOutOfFormatIsRejected(t *testing.T) {
	core, ws, dir := testWorkspace(t, nil, "")
	tok := obj{"id": "t1", "kind": "aws_keys", "values": obj{"aws_access_key_id": "AKIA-NOT-A-KEY", "aws_secret_access_key": strings.Repeat("a", 40)}}
	writeJSON(filepath.Join(dir, "canaries.json"), obj{"version": float64(1), "tokens": []any{tok}})
	m := newMapper(core, newWorkspace(dir, io.Discard, io.Discard))
	msg := failure(func() { m.entity("aws_access_key_id", "AKIAIOSFODNN7EXAMPLE", &mapRecord{path: []byte("f")}) })
	if !strings.Contains(msg, "canary value") || !strings.Contains(msg, "AKIA-NOT-A-KEY") {
		t.Fatalf("want a canary-value format error, got %q", msg)
	}
	_ = ws
}

// TestCapacities pins the number of distinct fakes each generator can offer.
// The FGNW universe is small (a few dozen family names), so the floors are
// asserted: shrinking a pool is a visible, reviewed change.
func TestCapacities(t *testing.T) {
	core, _, _ := testWorkspace(t, nil, "")
	floors := map[string]uint64{
		"hostname": 10000, "tenant_label": 10000, "org": 500, "project": 1000, "location": 300,
		"mail_domain": 200, "custom": 10000, "aws_account_id": 10000, "phone": 2000,
	}
	for _, name := range sortedKeys(floors) {
		size := core.tset(getStr(core.categories[name].generator, "templates", "")).size
		t.Logf("%-14s %7d", name, size)
		if size < floors[name] {
			t.Errorf("category %s offers only %d fakes, fewer than the floor %d", name, size, floors[name])
		}
	}
	g := core.categories["person"].generator
	people := uint64(len(core.blist(getStr(g, "first", ""))) * len(core.blist(getStr(g, "last", ""))))
	t.Logf("%-14s %7d (person, username, e-mail local parts per fake domain)", "people", people)
	if people < 5000 {
		t.Errorf("person generator offers only %d fakes", people)
	}
	roots := core.tset(getStr(core.categories["domain"].generator, "root_templates", "")).size
	t.Logf("%-14s %7d", "domain roots", roots)
	if roots < 50000 {
		t.Errorf("domain roots: only %d", roots)
	}
}
