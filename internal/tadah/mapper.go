package tadah

// map (SPEC §6): turn feature records into entities and substitutions.

import (
	"bytes"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

type entity struct {
	cat     string
	key     string
	fake    string
	gen     string
	attempt int
	canary  *canaryRef
}

// genResult is what a generator returns; a nil *genResult means KEEP.
type genResult struct {
	fake    string
	gen     string
	attempt int
	canary  *canaryRef
}

type mapRecord struct {
	cat   string
	path  []byte
	off   []byte
	value []byte
	key   string
}

type subVal struct {
	fake string
	cat  string
}

type pin struct {
	cat, key, fake string
}

type mapper struct {
	core       *Core
	ws         *Workspace
	key        []byte
	entities   map[[2]string]*entity
	fakes      map[string]map[string]bool
	allKeys    map[string]map[string]bool
	usedIDs    map[string]bool
	usedFields map[canaryRef]bool
	subs       map[string]subVal
	tokens     []obj
	tokenByID  map[string]obj
	lastEntity map[[2]string]*entity
	termIndex  map[[2]string]string
	pins       []pin
}

func newMapper(core *Core, ws *Workspace) *mapper {
	m := &mapper{
		core:       core,
		ws:         ws,
		key:        ws.key(),
		entities:   map[[2]string]*entity{},
		fakes:      map[string]map[string]bool{},
		allKeys:    map[string]map[string]bool{},
		usedIDs:    map[string]bool{},
		usedFields: map[canaryRef]bool{},
		subs:       map[string]subVal{},
		tokenByID:  map[string]obj{},
		lastEntity: map[[2]string]*entity{},
		termIndex:  map[[2]string]string{},
	}
	v := ws.vault()
	for _, e := range v.Entities {
		can := e.Canary
		if can != nil && *can == (canaryRef{}) {
			can = nil
		}
		m.store(&entity{e.Category, e.Key, e.Fake, e.Generator, int(e.Attempt), can})
	}
	for _, s := range v.Substitutions {
		m.subs[s.Real] = subVal{s.Fake, s.Category}
	}
	m.tokens = ws.canaries().Tokens
	for _, t := range m.tokens {
		m.tokenByID[getStr(t, "id", "")] = t
	}
	return m
}

func addTo(sets map[string]map[string]bool, cat, v string) {
	s := sets[cat]
	if s == nil {
		s = map[string]bool{}
		sets[cat] = s
	}
	s[v] = true
}

func (m *mapper) store(e *entity) {
	m.entities[[2]string{e.cat, e.key}] = e
	addTo(m.fakes, e.cat, e.fake)
	addTo(m.allKeys, e.cat, e.key)
	if e.canary != nil {
		m.usedIDs[e.canary.ID] = true
		m.usedFields[*e.canary] = true
	}
}

// acceptable is SPEC §6.4.
func (m *mapper) acceptable(cat, key, f string) bool {
	return f != key && !m.fakes[cat][f] && !m.allKeys[cat][f]
}

func (m *mapper) cat(name string) *category {
	c := m.core.categories[name]
	if c == nil {
		panic(errorf("unknown category '%s'", name))
	}
	return c
}

// ---------------------------------------------------------------------------
// generators (SPEC §6.5)

func (m *mapper) probe(cat, key string, size uint64, render func(uint64) string, name string) *genResult {
	if size == 0 {
		panic(errorf("empty generator space for %s", cat))
	}
	h := h48(m.key, cat, []byte(key))
	for attempt := uint64(0); attempt < size; attempt++ {
		f := render((h + attempt) % size)
		if m.acceptable(cat, key, f) {
			return &genResult{f, name, int(attempt), nil}
		}
	}
	panic(errorf("template space exhausted for category %s", cat))
}

func tokenValue(tok obj, field string) (string, bool) {
	vals := getObj(tok, "values")
	v, ok := vals[field]
	if !ok {
		return "", false
	}
	s, isStr := v.(string)
	if !isStr {
		panic(errorf("canary %s value '%s' is not a string", getStr(tok, "id", ""), field))
	}
	return s, true
}

func (m *mapper) generate(cat, key string, rec *mapRecord, gen obj) *genResult {
	core := m.core
	switch t := getStr(gen, "type", ""); t {
	case "template":
		ts := core.tset(getStr(gen, "templates", ""))
		cs := getStr(gen, "case", "none")
		return m.probe(cat, key, ts.size, func(i uint64) string {
			f := ts.render(i)
			switch cs {
			case "lower":
				return lowerStr(f)
			case "upper":
				return upperStr(f)
			}
			return f
		}, "template")

	case "person":
		first, last := core.blist(getStr(gen, "first", "")), core.blist(getStr(gen, "last", ""))
		lf, ll := uint64(len(first)), uint64(len(last))
		return m.probe(cat, key, mulSize(lf, ll), func(i uint64) string {
			return first[i%lf] + " " + last[(i/lf)%ll]
		}, "person")

	case "ipv4":
		type network struct{ base, size uint64 }
		var nets []network
		var total uint64
		for _, cidr := range core.blist(getStr(gen, "networks", "")) {
			base, prefix := parseCIDR(cidr)
			sz := (uint64(1) << (32 - prefix)) - 2
			mask := (uint64(0xFFFFFFFF) << (32 - prefix)) & 0xFFFFFFFF
			nets = append(nets, network{base & mask, sz})
			total += sz
		}
		return m.probe(cat, key, total, func(i uint64) string {
			for _, n := range nets {
				if i < n.size {
					x := n.base + 1 + i
					return fmt.Sprintf("%d.%d.%d.%d", x>>24, (x>>16)&255, (x>>8)&255, x&255)
				}
				i -= n.size
			}
			panic("ipv4 index out of range")
		}, "ipv4")

	case "shape":
		kp := int(getNum(gen, "keep_prefix", 0))
		hexmode := truthy(gen["hex"])
		fixedAll := getStr(gen, "fixed_digits", "")
		luhn := truthy(gen["luhn"])
		kb := []byte(key)
		if re := getStr(gen, "keep_re", ""); re != "" {
			if loc := core.cachedRe(re).FindIndex(kb); loc != nil && loc[0] == 0 {
				kp = max(kp, loc[1])
			}
		}
		if truthy(gen["auto_hex"]) && isLowerHexBody(kb[min(kp, len(kb)):]) {
			hexmode = true
		}
		for attempt := 0; attempt < 100; attempt++ {
			ks := keystream(m.key, cat, kb, attempt, len(kb))
			out := append([]byte(nil), kb...)
			fixed := fixedAll
			for i := max(kp, 0); i < len(kb); i++ {
				b, k := kb[i], ks[i]
				switch {
				case hexmode && isHexDigit(b):
					out[i] = "0123456789abcdef"[k%16]
				case isDigit(b):
					if fixed != "" {
						out[i] = fixed[0]
						fixed = fixed[1:]
					} else {
						out[i] = "0123456789"[k%10]
					}
				case 'a' <= b && b <= 'z':
					out[i] = "abcdefghijklmnopqrstuvwxyz"[k%26]
				case 'A' <= b && b <= 'Z':
					out[i] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"[k%26]
				}
			}
			if luhn {
				var idx []int
				for i, c := range out {
					if isDigit(c) {
						idx = append(idx, i)
					}
				}
				if len(idx) >= 2 {
					payload := make([]byte, 0, len(idx)-1)
					for _, i := range idx[:len(idx)-1] {
						payload = append(payload, out[i])
					}
					out[idx[len(idx)-1]] = '0' + luhnDigit(payload)
				}
			}
			if f := string(out); m.acceptable(cat, key, f) {
				return &genResult{f, "shape", attempt, nil}
			}
		}
		panic(errorf("shape generator could not find a unique fake for category %s", cat))

	case "uuid":
		return m.uuid(cat, key)

	case "email":
		var local, dom string
		if at := strings.LastIndexByte(key, '@'); at >= 0 {
			local, dom = key[:at], key[at+1:]
		} else { // no '@' (only from a hand-edited feature file): split as the expectations were generated
			if len(key) > 0 {
				local = key[:len(key)-1]
			}
			dom = key
		}
		d := m.entity(getStr(gen, "domain_category", ""), dom, rec)
		fdom, have := "", false
		if d != nil {
			fdom, have = d.fake, true
		}
		safe := false
		for _, s := range getStrList(gen, "safe_suffixes") {
			if have && strings.HasSuffix(fdom, s) {
				safe = true
			}
		}
		if !have || !safe {
			md := m.entity(getStr(gen, "mail_domain_category", ""), dom, rec)
			if md == nil {
				panic(errorf("mail domain category may not keep values"))
			}
			fdom = md.fake
		}
		if contains(getStrList(gen, "role_mailboxes"), local) {
			f := local + "@" + fdom
			if !m.acceptable(cat, key, f) {
				panic(errorf("email collision for %s", key))
			}
			return &genResult{f, "email", 0, nil}
		}
		sp := []byte(local)
		for i, c := range sp {
			if c == '.' || c == '_' || c == '-' {
				sp[i] = ' '
			}
		}
		spaced := string(sp)
		for _, pc := range getStrList(gen, "person_categories") {
			for _, probe := range []string{local, spaced} {
				tk, ok := m.termIndex[[2]string{pc, probe}]
				if !ok {
					continue
				}
				p := m.entity(pc, tk, rec)
				if p == nil {
					continue
				}
				f := lowerStr(m.render(pc, p, local)) + "@" + fdom
				if m.acceptable(cat, key, f) {
					return &genResult{f, "email", 0, nil}
				}
			}
		}
		ts := core.tset(getStr(gen, "local_templates", ""))
		return m.probe(cat, key, ts.size, func(i uint64) string {
			return lowerStr(ts.render(i)) + "@" + fdom
		}, "email")

	case "domain":
		tenants := getStrList(gen, "tenant_roots")
		sort.SliceStable(tenants, func(i, j int) bool { return len(tenants[i]) > len(tenants[j]) })
		if core.keep(m.cat(cat), []byte(key)) || contains(tenants, key) {
			return nil
		}
		labels := strings.Split(key, ".")
		var subs []string
		var fakeRoot, labelCat string
		tenant, found := "", false
		for _, x := range tenants {
			if strings.HasSuffix(key, "."+x) {
				tenant, found = x, true
				break
			}
		}
		if found {
			subs = strings.Split(key[:len(key)-len(tenant)-1], ".")
			fakeRoot = tenant
			labelCat = getStr(gen, "tenant_label_category", "")
		} else {
			n := 2
			if len(labels) >= 3 && contains(getStrList(gen, "second_levels"), labels[len(labels)-2]) &&
				len(labels[len(labels)-1]) == 2 {
				n = 3
			}
			n = min(n, len(labels))
			root := strings.Join(labels[len(labels)-n:], ".")
			subs = labels[:len(labels)-n]
			labelCat = getStr(gen, "label_category", "")
			if len(subs) == 0 {
				ts := core.tset(getStr(gen, "root_templates", ""))
				return m.probe(cat, key, ts.size, ts.render, "domain")
			}
			r := m.entity(cat, root, rec)
			if r == nil {
				return nil
			}
			fakeRoot = r.fake
		}
		generic := map[string]bool{}
		for _, g := range getStrList(gen, "generic_labels") {
			generic[g] = true
		}
		parts := make([]string, 0, len(subs)+1)
		for _, l := range subs {
			if generic[l] {
				parts = append(parts, l)
				continue
			}
			if le := m.entity(labelCat, l, rec); le != nil {
				parts = append(parts, le.fake)
			} else {
				parts = append(parts, l)
			}
		}
		f := strings.Join(append(parts, fakeRoot), ".")
		if f == key {
			return nil
		}
		if !m.acceptable(cat, key, f) {
			panic(errorf("domain collision for %s", key))
		}
		return &genResult{f, "domain", 0, nil}

	case "canary":
		field := getStr(gen, "field", "")
		if pw := getStr(gen, "pair_with", ""); pw != "" {
			p := m.lastEntity[[2]string{string(rec.path), pw}]
			if p != nil && p.canary != nil && !m.usedFields[canaryRef{p.canary.ID, field}] {
				if tok := m.tokenByID[p.canary.ID]; tok != nil {
					if v, ok := tokenValue(tok, field); ok {
						return &genResult{v, "canary", 0, &canaryRef{getStr(tok, "id", ""), field}}
					}
				}
			}
		}
		kind := getStr(gen, "kind", "")
		for _, tok := range m.tokens {
			id := getStr(tok, "id", "")
			if k, ok := tok["kind"].(string); ok && k == kind && !m.usedIDs[id] {
				v, ok := tokenValue(tok, field)
				if !ok {
					panic(errorf("canary %s has no value '%s'", id, field))
				}
				return &genResult{v, "canary", 0, &canaryRef{id, field}}
			}
		}
		if fb := getObj(gen, "fallback"); len(fb) > 0 {
			return m.generate(cat, key, rec, fb)
		}
		panic(errorf("canary pool exhausted for kind %s: run tadah mint", kind))

	default:
		panic(errorf("unknown generator type '%s'", t))
	}
}

// uuid is SPEC §6.5 uuid: a UUID or GUID with the same version and variant as
// the real one, so that a validator that checks them still accepts it.
func (m *mapper) uuid(cat, key string) *genResult {
	kb := []byte(key)
	if len(kb) != 36 || kb[8] != '-' || kb[13] != '-' || kb[18] != '-' || kb[23] != '-' {
		panic(errorf("%s: %q is not a UUID", cat, key))
	}
	for attempt := 0; attempt < 100; attempt++ {
		ks := keystream(m.key, cat, kb, attempt, len(kb))
		out := append([]byte(nil), kb...)
		for i, b := range kb {
			if !isHexDigit(b) {
				continue
			}
			d := "0123456789abcdef"[ks[i]%16]
			switch i {
			case 14: // version
				d = lowerStr(string(b))[0]
			case 19: // variant: keep its two high bits
				d = "0123456789abcdef"[(hexVal(b)&0xC)|(ks[i]&3)]
			}
			out[i] = d
		}
		if f := string(out); m.acceptable(cat, key, f) {
			return &genResult{f, "uuid", attempt, nil}
		}
	}
	panic(errorf("uuid generator could not find a unique fake for category %s", cat))
}

func isLowerHexBody(b []byte) bool {
	n := 0
	for _, c := range b {
		switch {
		case isDigit(c) || ('a' <= c && c <= 'f'):
			n++
		case ('A' <= c && c <= 'Z') || ('g' <= c && c <= 'z'):
			return false
		}
	}
	return n >= 16
}

func parseCIDR(cidr string) (uint64, uint64) {
	addr, pfx, ok := strings.Cut(cidr, "/")
	prefix, err := strconv.Atoi(pfx)
	parts := strings.Split(addr, ".")
	if !ok || err != nil || prefix < 0 || prefix > 30 || len(parts) != 4 {
		panic(errorf("invalid network %q", cidr))
	}
	var base uint64
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			panic(errorf("invalid network %q", cidr))
		}
		base = base<<8 | uint64(n)
	}
	return base, uint64(prefix)
}

// entity is SPEC §6.4; nil means KEEP.
func (m *mapper) entity(cat, key string, rec *mapRecord) *entity {
	if e := m.entities[[2]string{cat, key}]; e != nil {
		return e
	}
	c := m.cat(cat)
	res := m.generate(cat, key, rec, c.generator)
	if res == nil {
		return nil
	}
	e := &entity{cat, key, res.fake, res.gen, res.attempt, res.canary}
	m.store(e)
	return e
}

// render is SPEC §6.6.
func (m *mapper) render(cat string, ent *entity, s string) string {
	c := m.cat(cat)
	g := ent.gen
	if g == "pinned" {
		g = getStr(c.generator, "type", "")
	}
	fake := ent.fake
	switch {
	case g == "person":
		first, last := fake, ""
		if sp := strings.IndexByte(fake, ' '); sp >= 0 {
			first, last = fake[:sp], fake[sp+1:]
		}
		var out string
		switch {
		case strings.Contains(s, ","):
			out = last + ", " + first
		case strings.Contains(s, " "):
			out = first + " " + last
		case strings.Contains(s, "."):
			out = lowerStr(first + "." + last)
		case (hasUpper(s) || hasLower(s)) && !hasUpper(s):
			out = lowerStr(first[:min(1, len(first))] + last)
		default:
			out = first
		}
		return upperRule(s, out)
	case g == "canary":
		return fake
	case g == "shape" && c.normalize == "digits":
		out := []byte(s)
		j := 0
		for i := 0; i < len(out); i++ {
			if isDigit(out[i]) {
				for j < len(fake) && !isDigit(fake[j]) {
					j++
				}
				if j < len(fake) {
					out[i] = fake[j]
					j++
				}
			}
		}
		return string(out)
	}
	if !strings.Contains(s, " ") && strings.Contains(fake, " ") &&
		(!hasUpper(s) || !hasLower(s) || (len(s) > 1 && hasUpper(s[1:]))) {
		fake = strings.ReplaceAll(fake, " ", "-")
		if !hasUpper(s) {
			fake = lowerStr(fake)
		}
	}
	if c.normalize == "lower" {
		return upperRule(s, fake)
	}
	return fake
}

func (m *mapper) keyFor(cat string, value []byte) string {
	if k, ok := m.termIndex[[2]string{cat, lowerStr(string(value))}]; ok {
		return k
	}
	return normalize(m.cat(cat).normalize, string(value))
}

func (m *mapper) run() {
	core := m.core
	for _, entry := range m.ws.terms().Terms {
		if core.categories[entry.Category] == nil {
			panic(errorf("terms.json uses unknown category '%s'", entry.Category))
		}
		id := entry.ID
		if id == "" {
			if len(entry.Values) == 0 {
				panic(errorf("a terms.json entry for %s has no values", entry.Category))
			}
			id = entry.Values[0]
		}
		ek := lowerStr(id)
		for _, v := range entry.Values {
			k := [2]string{entry.Category, lowerStr(v)}
			if _, ok := m.termIndex[k]; !ok {
				m.termIndex[k] = ek
			}
		}
		if entry.Fake != "" {
			m.pins = append(m.pins, pin{entry.Category, ek, entry.Fake})
		}
	}

	var recs []*mapRecord
	fdir := m.ws.p("features")
	if isDir(fdir) {
		ents, err := os.ReadDir(fdir)
		if err != nil {
			panic(errorf("%v", err))
		}
		for _, de := range ents {
			fn := de.Name()
			if !strings.HasSuffix(fn, ".txt") {
				continue
			}
			cat := fn[:len(fn)-4]
			if !core.enabled(cat) {
				m.ws.warn("skipping features for unknown or disabled category %s", cat)
				continue
			}
			for _, line := range bytes.Split(readBytes(m.ws.p("features", fn)), []byte("\n")) {
				if len(line) == 0 || line[0] == '#' {
					continue
				}
				f := bytes.Split(line, []byte("\t"))
				if len(f) < 4 {
					m.ws.warn("skipping malformed feature line in %s", fn)
					continue
				}
				value := unescape(f[3])
				if len(value) == 0 || !isSafeValue(value) {
					m.ws.warn("skipping a feature value that is not printable UTF-8 in %s", fn)
					continue
				}
				recs = append(recs, &mapRecord{cat: cat, path: unescape(f[0]), off: unescape(f[1]), value: value})
			}
		}
	}
	sort.SliceStable(recs, func(i, j int) bool {
		a, b := recs[i], recs[j]
		if c := bytes.Compare(a.path, b.path); c != 0 {
			return c < 0
		}
		if c := cmpLeadingInt(a.off, b.off); c != 0 {
			return c < 0
		}
		if c := bytes.Compare(a.off, b.off); c != 0 {
			return c < 0
		}
		if a.cat != b.cat {
			return a.cat < b.cat
		}
		return bytes.Compare(a.value, b.value) < 0
	})
	for _, r := range recs {
		r.key = m.keyFor(r.cat, r.value)
		addTo(m.allKeys, r.cat, r.key)
	}
	for _, p := range m.pins {
		ent := m.entities[[2]string{p.cat, p.key}]
		if ent == nil {
			m.store(&entity{p.cat, p.key, p.fake, "pinned", 0, nil})
		} else if ent.fake != p.fake {
			panic(errorf("pin for %s '%s' conflicts with the existing mapping '%s'; edit vault.json to change it",
				p.cat, p.key, ent.fake))
		}
	}
	added := 0
	for _, r := range recs {
		ent := m.entity(r.cat, r.key, r)
		if ent == nil {
			continue
		}
		m.lastEntity[[2]string{string(r.path), r.cat}] = ent
		v := string(r.value)
		fake := m.render(r.cat, ent, v)
		if _, ok := m.subs[v]; !ok && fake != v {
			m.subs[v] = subVal{fake, r.cat}
			added++
		}
	}
	m.save()
	m.ws.warn("mapped %d record(s): %d new substitution(s), %d total", len(recs), added, len(m.subs))
}

func (m *mapper) save() {
	ents := make([]*entity, 0, len(m.entities))
	for _, e := range m.entities {
		ents = append(ents, e)
	}
	sort.Slice(ents, func(i, j int) bool {
		if ents[i].cat != ents[j].cat {
			return ents[i].cat < ents[j].cat
		}
		return ents[i].key < ents[j].key
	})
	out := vaultOut{Version: 1, Entities: make([]vaultEntityOut, 0, len(ents)), Substitutions: make([]vaultSub, 0, len(m.subs))}
	for _, e := range ents {
		out.Entities = append(out.Entities, vaultEntityOut{e.cat, e.key, e.fake, e.gen, e.attempt, e.canary})
	}
	for _, real := range sortedKeys(m.subs) {
		out.Substitutions = append(out.Substitutions, vaultSub{real, m.subs[real].fake, m.subs[real].cat})
	}
	writeJSON(m.ws.p("vault.json"), out)
}

func cmdMap(core *Core, ws *Workspace) {
	ws.require()
	newMapper(core, ws).run()
}
