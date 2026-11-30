// Command fgnwctx builds ta-dah's fake business, core/context/tadah.json, from
// the fake data in an FGNW checkout (https://github.com/Get-Sybers/FGNW).
//
//	go run ./tools/fgnwctx --fgnw ../FGNW --out core/context/tadah.json
//
// FGNW is not test data here: it is what ta-dah substitutes sensitive values
// FOR. Every FGNW value is therefore reduced to the format of the thing it
// will replace (a person is "First Last", a host label is DNS-safe and fits
// NetBIOS, a domain is under a reserved TLD ...). The formats are declared once,
// in core/ruleset.json (list_formats), and the generator refuses to write a
// context that breaks them. Output is deterministic.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
)

// options are the knobs of one generation.
type options struct {
	// TLD is the reserved top-level domain (RFC 2606) every generated domain,
	// mail domain and URL host ends in. FGNW's own ".ninja" is a real
	// registrable gTLD, which would break ta-dah's guarantee that no fake can
	// belong to a third party. This is the one knob.
	TLD string
	// Commit is the FGNW commit recorded as provenance.
	Commit string
	// ListFormats are the ruleset's list_formats; every list is checked
	// against them. Nil skips the check.
	ListFormats map[string]string
}

const attribution = "Names, villages, organisations and techniques are fictional characters and places of the " +
	"Naruto franchise (Masashi Kishimoto / Shueisha), taken from the fan range Get-Sybers/FGNW; " +
	"see FGNW blueprints/FGNW/campaign/content/credits.md. Used as placeholder data only."

type contextFile struct {
	Version     int     `json:"version"`
	Name        string  `json:"name"`
	Description string  `json:"description"`
	Source      source  `json:"source"`
	Profile     profile `json:"profile"`
	Lists       lists   `json:"lists"`
}

type source struct {
	Repository  string `json:"repository"`
	Commit      string `json:"commit"`
	Generator   string `json:"generator"`
	Attribution string `json:"attribution"`
}

type staffMember struct {
	Name       string `json:"name"`
	Title      string `json:"title"`
	Department string `json:"department"`
	Login      string `json:"login"`
	Email      string `json:"email"`
}

type forestDomain struct {
	Name    string `json:"name"`
	NetBIOS string `json:"netbios"`
	DC      string `json:"dc"`
	Users   int    `json:"users"`
}

type profile struct {
	Company       string            `json:"company"`
	LegalName     string            `json:"legal_name"`
	Industry      string            `json:"industry"`
	Headquarters  string            `json:"headquarters"`
	PrimaryDomain string            `json:"primary_domain"`
	OtherDomains  []string          `json:"other_domains"`
	ADDomain      string            `json:"ad_domain"`
	ADDomains     []forestDomain    `json:"ad_domains"`
	Departments   []string          `json:"departments"`
	Staff         []staffMember     `json:"staff"`
	Subsidiaries  []string          `json:"subsidiaries"`
	Systems       map[string]string `json:"systems"`
	Networks      map[string]string `json:"networks"`
}

type lists struct {
	FirstNames      []string `json:"first_names"`
	LastNames       []string `json:"last_names"`
	OrgNames        []string `json:"org_names"`
	OrgKinds        []string `json:"org_kinds"`
	Codenames       []string `json:"codenames"`
	HostSites       []string `json:"host_sites"`
	HostRoles       []string `json:"host_roles"`
	DomainWords     []string `json:"domain_words"`
	PlaceStems      []string `json:"place_stems"`
	PlaceLands      []string `json:"place_lands"`
	PlaceNames      []string `json:"place_names"`
	PlaceDirections []string `json:"place_directions"`
	PlaceKinds      []string `json:"place_kinds"`

	EmailLocalTemplates []string `json:"email_local_templates"`
	DomainRootTemplates []string `json:"domain_root_templates"`
	MailDomainTemplates []string `json:"mail_domain_templates"`
	HostLabelTemplates  []string `json:"host_label_templates"`
	TenantLabelTemplate []string `json:"tenant_label_templates"`
	OrgTemplates        []string `json:"org_templates"`
	ProjectTemplates    []string `json:"project_templates"`
	LocationTemplates   []string `json:"location_templates"`
	CustomTemplates     []string `json:"custom_templates"`
	PhoneTemplates      []string `json:"phone_templates"`
	AWSAccountTemplates []string `json:"aws_account_templates"`
	URLTemplates        []string `json:"url_templates"`
	IPv4Networks        []string `json:"ipv4_networks"`
}

// reservedTLDs are the RFC 2606 TLDs a fake domain may use.
var reservedTLDs = map[string]bool{"example": true, "test": true, "invalid": true}

// translit rewrites a domain's top-level label to the reserved TLD:
// konohagakure.fire.ninja -> konohagakure.fire.example.
func translit(domain, tld string) string {
	labels := strings.Split(strings.ToLower(strings.TrimSpace(domain)), ".")
	if len(labels) < 2 {
		return labels[0] + "." + tld
	}
	return strings.Join(labels[:len(labels)-1], ".") + "." + tld
}

func build(fsys fs.FS, opt options) (*contextFile, error) {
	if !reservedTLDs[opt.TLD] {
		return nil, fmt.Errorf("--tld %q is not an RFC 2606 reserved TLD (example, test, invalid)", opt.TLD)
	}
	chars, err := readCharacters(fsys)
	if err != nil {
		return nil, err
	}
	lab, err := readADLab(fsys)
	if err != nil {
		return nil, err
	}
	vms, err := readRangeVMs(fsys)
	if err != nil {
		return nil, err
	}
	sites, err := readWebsites(fsys)
	if err != nil {
		return nil, err
	}
	jutsu, err := readLines(fsys, ninjutsuTXT)
	if err != nil {
		return nil, err
	}
	mailDomains, err := readMailDomains(fsys)
	if err != nil {
		return nil, err
	}
	credits, err := fs.ReadFile(fsys, creditsMD)
	if err != nil {
		return nil, err
	}
	if !bytes.Contains(credits, []byte("Kishimoto")) {
		return nil, fmt.Errorf("%s no longer credits the source of the names; update the attribution before generating", creditsMD)
	}

	names := buildNames(chars, lab)
	stems := villageStems(fsys)
	hostSites, hostRoles := buildHosts(vms, stems)
	l := lists{
		FirstNames:      names.First,
		LastNames:       names.Last,
		OrgNames:        buildOrgs(chars, lab),
		OrgKinds:        orgKinds,
		Codenames:       buildCodenames(jutsu, characterNames(chars, lab)),
		HostSites:       hostSites,
		HostRoles:       hostRoles,
		DomainWords:     buildDomainWords(siteLabels(sites), lab, stems),
		PlaceLands:      lands(fsys),
		PlaceNames:      placeNames(chars, lab),
		PlaceDirections: placeDirections,
		PlaceKinds:      placeKinds,
	}
	for _, s := range stems {
		if len(s) >= 2 {
			l.PlaceStems = append(l.PlaceStems, titleCase(s))
		}
	}
	tld := opt.TLD
	l.EmailLocalTemplates = []string{"{first_names}.{last_names}"}
	l.DomainRootTemplates = []string{"{domain_words}." + tld, "{domain_words}-{domain_words}." + tld}
	l.MailDomainTemplates = []string{"{domain_words}-mail." + tld}
	l.HostLabelTemplates = []string{"{host_sites}-{host_roles}", "{host_sites}-{host_roles}#", "{host_sites}-{host_roles}##"}
	l.TenantLabelTemplate = []string{"tadah-{host_sites}", "tadah-{host_sites}-##", "tadah-{host_sites}-###"}
	l.OrgTemplates = []string{"{org_names}", "{last_names} {org_kinds}"}
	l.ProjectTemplates = []string{"{codenames}", "{codenames}-{codenames}"}
	l.LocationTemplates = []string{
		"{place_stems}gakure",
		"Land of {place_lands}",
		"{place_names}",
		"{place_directions} {place_stems}gakure",
		"{place_stems}gakure {place_kinds}",
		"{place_directions} {place_stems}gakure {place_kinds}",
	}
	l.CustomTemplates = []string{"TADAH-####"}
	l.PhoneTemplates = []string{"+1 202-555-01##", "+44 20 7946 0###", "+44 7700 900###"}
	l.AWSAccountTemplates = []string{"11112222####"}
	l.URLTemplates = []string{"https://link.tadah." + tld + "/r/######"}
	l.IPv4Networks = []string{"198.18.0.0/15"}

	if err := checkPools(l); err != nil {
		return nil, err
	}
	if err := checkFormats(l, opt.ListFormats); err != nil {
		return nil, err
	}
	return &contextFile{
		Version: 1,
		Name:    "tadah",
		Description: "Ta-dah Holdings: the pre-established fake business every real value is mapped into. " +
			"Its people, villages, hosts and domains come from the fake data in FGNW, each reduced to the format of what it replaces. " +
			"All domains use the RFC 2606 ." + tld + " TLD, all IPv4 addresses come from the RFC 2544 benchmarking range, " +
			"and phone numbers come from ranges reserved for fiction.",
		Source: source{
			Repository:  "Get-Sybers/FGNW",
			Commit:      opt.Commit,
			Generator:   "tools/fgnwctx",
			Attribution: attribution,
		},
		Profile: buildProfile(chars, lab, vms, mailDomains, names, l, tld),
		Lists:   l,
	}, nil
}

// minimum pool sizes below which FGNW is too thin to be a fake business.
var minPool = map[string]int{
	"first_names": 50, "last_names": 20, "org_names": 10, "codenames": 10,
	"host_sites": 3, "host_roles": 3, "domain_words": 30, "place_stems": 3, "place_lands": 2,
}

func checkPools(l lists) error {
	got := map[string]int{
		"first_names": len(l.FirstNames), "last_names": len(l.LastNames), "org_names": len(l.OrgNames),
		"codenames": len(l.Codenames), "host_sites": len(l.HostSites), "host_roles": len(l.HostRoles),
		"domain_words": len(l.DomainWords), "place_stems": len(l.PlaceStems), "place_lands": len(l.PlaceLands),
	}
	for _, k := range sortedKeys(minPool) {
		if got[k] < minPool[k] {
			return fmt.Errorf("the FGNW data yields only %d %s (need at least %d)", got[k], k, minPool[k])
		}
	}
	return nil
}

// checkFormats validates every list against the ruleset's list_formats.
func checkFormats(l lists, formats map[string]string) error {
	if formats == nil {
		return nil
	}
	byName := map[string][]string{}
	raw, _ := json.Marshal(l)
	if err := json.Unmarshal(raw, &byName); err != nil {
		return err
	}
	for _, name := range sortedKeys(formats) {
		items, ok := byName[name]
		if !ok {
			continue
		}
		re, err := regexp.Compile(formats[name])
		if err != nil {
			return fmt.Errorf("list_formats[%s]: %w", name, err)
		}
		if err := mustFormat(name, items, re); err != nil {
			return err
		}
	}
	return nil
}

func buildProfile(chars []character, lab adLab, vms []vm, mailDomains []string, names namePools, l lists, tld string) profile {
	title := map[string]string{}
	for _, c := range chars {
		if f, ok := foldASCII(c.Title); ok && c.Title != "" {
			title[c.Login] = f
		}
	}
	inPool := func(pool []string, s string) bool {
		for _, p := range pool {
			if p == s {
				return true
			}
		}
		return false
	}

	prof := profile{
		Company:       "Ta-dah Holdings",
		LegalName:     "Ta-dah Holdings Ltd",
		Industry:      "Diversified services group operating through the hidden-village subsidiaries",
		PrimaryDomain: "tadah." + tld,
		Systems:       map[string]string{},
		Networks:      map[string]string{},
	}
	if len(l.PlaceStems) > 0 {
		prof.Headquarters = l.PlaceStems[0] + "gakure"
	}

	// Domains: the AD forest under the reserved TLD, the largest domain as the
	// headquarters domain.
	other := newSet()
	biggest := -1
	for _, d := range lab.Domains {
		prof.ADDomains = append(prof.ADDomains, forestDomain{
			Name: translit(d.Name, tld), NetBIOS: d.NetBIOS, DC: d.DC, Users: len(d.Users),
		})
		other.add(translit(d.Name, tld))
		if len(d.Users) > biggest {
			biggest = len(d.Users)
			prof.ADDomain = strings.ToUpper(translit(d.Name, tld))
		}
	}
	for _, m := range mailDomains {
		other.add(translit(m, tld))
	}
	prof.OtherDomains = other.items
	sort.Strings(prof.OtherDomains)

	// Departments are the OUs; subsidiaries are the villages the domains serve.
	dept, subs := newSet(), newSet()
	for _, d := range lab.Domains {
		for _, ou := range d.OUs {
			dept.add(ou)
		}
		count := map[string]int{}
		for _, u := range d.Users {
			if s, ok := orgName(u.City); ok {
				count[s]++
			}
		}
		best, n := "", 0
		for _, k := range sortedKeys(count) {
			if count[k] > n {
				best, n = k, count[k]
			}
		}
		if best != "" {
			subs.add(best)
		}
	}
	prof.Departments = dept.items
	sort.Strings(prof.Departments)
	prof.Subsidiaries = subs.items

	// Staff: every AD account whose name is a valid substitute person, so each
	// entry can be used as a pin (terms.json "fake") for a person or username.
	for _, d := range lab.Domains {
		for _, u := range d.Users {
			f, ok1 := nameToken(u.Given)
			s, ok2 := nameToken(u.Surname)
			if !ok1 || !ok2 || !inPool(names.First, f) || !inPool(names.Last, s) {
				continue
			}
			dep := ""
			if o, ok := orgName(u.City); ok {
				dep = o
			}
			t := title[u.Login]
			if t == "" {
				t = "Staff"
			}
			prof.Staff = append(prof.Staff, staffMember{
				Name: f + " " + s, Title: t, Department: dep, Login: u.Login,
				Email: u.Login + "@" + translit(d.Name, tld),
			})
		}
	}

	// Systems: every lab host with its fully qualified fake name.
	for _, h := range lab.Hosts {
		prof.Systems[h.Hostname] = h.Hostname + "." + translit(h.Domain, tld)
	}
	// Networks: one /24 per site, taken from the VLAN FGNW puts it on, inside
	// the reserved 198.18.0.0/15 range.
	for _, v := range vms {
		if v.Site != "" && v.VLAN > 0 && v.VLAN < 256 {
			prof.Networks[v.Site] = fmt.Sprintf("198.18.%d.0/24", v.VLAN)
		}
	}
	return prof
}

func render(c *contextFile) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func readListFormats(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rs struct {
		ListFormats map[string]string `json:"list_formats"`
	}
	if err := json.Unmarshal(data, &rs); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return rs.ListFormats, nil
}

func gitHead(dir string) (string, error) {
	out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		return "", errors.New("cannot read the FGNW commit with git; pass --commit")
	}
	return strings.TrimSpace(string(out)), nil
}

func main() {
	fgnw := flag.String("fgnw", "", "path to an FGNW checkout (required)")
	out := flag.String("out", "core/context/tadah.json", "output file, or - for stdout")
	tld := flag.String("tld", "example", "RFC 2606 reserved TLD for every generated domain (example, test, invalid)")
	commit := flag.String("commit", "", "FGNW commit to record (default: git rev-parse HEAD of --fgnw)")
	ruleset := flag.String("ruleset", "core/ruleset.json", "ruleset whose list_formats the lists are checked against (skipped if missing)")
	flag.Parse()
	fail := func(err error) {
		fmt.Fprintln(os.Stderr, "fgnwctx:", err)
		os.Exit(1)
	}
	if *fgnw == "" {
		fail(errors.New("--fgnw is required"))
	}
	opt := options{TLD: *tld, Commit: *commit}
	if opt.Commit == "" {
		c, err := gitHead(*fgnw)
		if err != nil {
			fail(err)
		}
		opt.Commit = c
	}
	if formats, err := readListFormats(*ruleset); err == nil {
		opt.ListFormats = formats
	} else {
		fmt.Fprintf(os.Stderr, "fgnwctx: warning: lists not checked against %s: %v\n", *ruleset, err)
	}
	c, err := build(os.DirFS(*fgnw), opt)
	if err != nil {
		fail(err)
	}
	data, err := render(c)
	if err != nil {
		fail(err)
	}
	if *out == "-" {
		os.Stdout.Write(data)
	} else if err := os.WriteFile(*out, data, 0o644); err != nil {
		fail(err)
	}
	summary(os.Stderr, c)
}

func summary(w *os.File, c *contextFile) {
	l := c.Lists
	fmt.Fprintf(w, "fgnwctx: %d first x %d last names, %d orgs, %d codenames, %d host sites x %d roles, %d domain words, %d staff\n",
		len(l.FirstNames), len(l.LastNames), len(l.OrgNames), len(l.Codenames), len(l.HostSites), len(l.HostRoles),
		len(l.DomainWords), len(c.Profile.Staff))
}
