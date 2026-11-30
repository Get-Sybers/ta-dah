package main

// Readers for the FGNW files the context is built from. Every reader takes an
// fs.FS rooted at an FGNW checkout, so tests can use an in-memory tree.

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Paths of the FGNW files that are read, relative to the checkout root.
const (
	charactersCSV = "blueprints/FGNW/campaign/content/AD/characters.csv"
	adConfigJSON  = "blueprints/FGNW/campaign/ad/NARUTO/data/config.json"
	rangeConfig   = "blueprints/FGNW/range-config.yml"
	websitesCSV   = "blueprints/FGNW/campaign/content/www/FGNW_character_websites.csv"
	ninjutsuTXT   = "blueprints/FGNW/campaign/content/ninjutsu.txt"
	inboxesYML    = "blueprints/FGNW/campaign/content/OWA/user-inboxes.yml"
	creditsMD     = "blueprints/FGNW/campaign/content/credits.md"
)

// bom is the UTF-8 byte order mark some CSV exports start with.
const bom = "\xef\xbb\xbf"

// character is one row of AD/characters.csv.
type character struct {
	Login, Given, Surname, Display string
	Department, Village, Title     string
	Groups                         []string
}

func readCharacters(fsys fs.FS) ([]character, error) {
	f, err := fsys.Open(charactersCSV)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	head, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", charactersCSV, err)
	}
	col := map[string]int{}
	for i, h := range head {
		col[strings.TrimPrefix(h, bom)] = i
	}
	for _, need := range []string{"sAMAccountName", "givenName", "sn", "displayName", "department", "village", "title", "groups"} {
		if _, ok := col[need]; !ok {
			return nil, fmt.Errorf("%s: no %s column", charactersCSV, need)
		}
	}
	get := func(rec []string, name string) string {
		if i := col[name]; i < len(rec) {
			return strings.TrimSpace(rec[i])
		}
		return ""
	}
	var out []character
	for {
		rec, err := r.Read()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("%s: %w", charactersCSV, err)
		}
		c := character{
			Login: get(rec, "sAMAccountName"), Given: get(rec, "givenName"), Surname: get(rec, "sn"),
			Display: get(rec, "displayName"), Department: get(rec, "department"),
			Village: get(rec, "village"), Title: get(rec, "title"),
		}
		for _, g := range strings.Split(get(rec, "groups"), "|") {
			if g = strings.TrimSpace(g); g != "" {
				c.Groups = append(c.Groups, g)
			}
		}
		if c.Login != "" {
			out = append(out, c)
		}
	}
	return out, nil
}

// adUser is one account of the NARUTO AD lab.
type adUser struct {
	Login, Given, Surname, City string
	Domain                      string // the lab domain the account lives in
	Groups                      []string
}

type adDomain struct {
	Name, NetBIOS, DC string
	OUs, Groups       []string
	Users             []adUser
}

type adHost struct {
	Key, Hostname, Domain, Type string
}

type adLab struct {
	Domains []adDomain
	Hosts   []adHost
}

func readADLab(fsys fs.FS) (adLab, error) {
	data, err := fs.ReadFile(fsys, adConfigJSON)
	if err != nil {
		return adLab{}, err
	}
	var raw struct {
		Lab struct {
			Hosts map[string]struct {
				Hostname string `json:"hostname"`
				Type     string `json:"type"`
				Domain   string `json:"domain"`
			} `json:"hosts"`
			Domains map[string]struct {
				DC                string                                `json:"dc"`
				NetBIOSName       string                                `json:"netbios_name"`
				OrganisationUnits map[string]json.RawMessage            `json:"organisation_units"`
				Groups            map[string]map[string]json.RawMessage `json:"groups"`
				Users             map[string]struct {
					Firstname string   `json:"firstname"`
					Surname   string   `json:"surname"`
					City      string   `json:"city"`
					Groups    []string `json:"groups"`
				} `json:"users"`
			} `json:"domains"`
		} `json:"lab"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return adLab{}, fmt.Errorf("%s: %w", adConfigJSON, err)
	}
	if len(raw.Lab.Domains) == 0 {
		return adLab{}, fmt.Errorf("%s: lab.domains is empty", adConfigJSON)
	}
	var lab adLab
	for _, name := range sortedKeys(raw.Lab.Domains) {
		d := raw.Lab.Domains[name]
		dom := adDomain{Name: name, NetBIOS: d.NetBIOSName, DC: d.DC, OUs: sortedKeys(d.OrganisationUnits)}
		for _, kind := range sortedKeys(d.Groups) {
			dom.Groups = append(dom.Groups, sortedKeys(d.Groups[kind])...)
		}
		for _, login := range sortedKeys(d.Users) {
			u := d.Users[login]
			dom.Users = append(dom.Users, adUser{
				Login: login, Given: u.Firstname, Surname: u.Surname, City: u.City, Domain: name, Groups: u.Groups,
			})
		}
		lab.Domains = append(lab.Domains, dom)
	}
	for _, key := range sortedKeys(raw.Lab.Hosts) {
		h := raw.Lab.Hosts[key]
		lab.Hosts = append(lab.Hosts, adHost{Key: key, Hostname: h.Hostname, Domain: h.Domain, Type: h.Type})
	}
	return lab, nil
}

// vm is one VM of range-config.yml.
type vm struct {
	Name         string // without the "{{ range_id }}-" prefix
	VLAN         int
	LastOctet    int
	Site, Role   string // from the <site>-<role><n> convention; empty for other names
	RoleSequence string
}

var (
	vmBlockRe  = regexp.MustCompile(`(?m)^\s*-\s+vm_name:`)
	vmHostRe   = regexp.MustCompile(`(?m)^\s*hostname:\s*"?\{\{\s*range_id\s*\}\}-([a-z0-9-]+)"?\s*$`)
	vmVLANRe   = regexp.MustCompile(`(?m)^\s*vlan:\s*([0-9]+)\s*$`)
	vmOctetRe  = regexp.MustCompile(`(?m)^\s*ip_last_octet:\s*([0-9]+)\s*$`)
	vmNameRe   = regexp.MustCompile(`^([a-z]+)-([a-z]+)([0-9]*)$`)
	rangeIDErr = "no VM with a {{ range_id }}-<name> hostname"
)

func readRangeVMs(fsys fs.FS) ([]vm, error) {
	data, err := fs.ReadFile(fsys, rangeConfig)
	if err != nil {
		return nil, err
	}
	text := string(data)
	idx := vmBlockRe.FindAllStringIndex(text, -1)
	var vms []vm
	for i, loc := range idx {
		end := len(text)
		if i+1 < len(idx) {
			end = idx[i+1][0]
		}
		block := text[loc[0]:end]
		m := vmHostRe.FindStringSubmatch(block)
		if m == nil {
			continue
		}
		v := vm{Name: m[1]}
		if n := vmVLANRe.FindStringSubmatch(block); n != nil {
			v.VLAN, _ = strconv.Atoi(n[1])
		}
		if n := vmOctetRe.FindStringSubmatch(block); n != nil {
			v.LastOctet, _ = strconv.Atoi(n[1])
		}
		if n := vmNameRe.FindStringSubmatch(v.Name); n != nil {
			v.Site, v.Role, v.RoleSequence = n[1], n[2], n[3]
		}
		vms = append(vms, v)
	}
	if len(vms) == 0 {
		return nil, fmt.Errorf("%s: %s", rangeConfig, rangeIDErr)
	}
	return vms, nil
}

// website is one row of www/FGNW_character_websites.csv.
type website struct {
	Village, URL, Category string
}

func readWebsites(fsys fs.FS) ([]website, error) {
	f, err := fsys.Open(websitesCSV)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	head, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", websitesCSV, err)
	}
	col := map[string]int{}
	for i, h := range head {
		col[strings.TrimPrefix(h, bom)] = i
	}
	u, ok := col["url"]
	if !ok {
		return nil, fmt.Errorf("%s: no url column", websitesCSV)
	}
	var out []website
	for {
		rec, err := r.Read()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("%s: %w", websitesCSV, err)
		}
		if u >= len(rec) {
			continue
		}
		w := website{URL: strings.TrimSpace(rec[u])}
		if i, ok := col["village"]; ok && i < len(rec) {
			w.Village = strings.TrimSpace(rec[i])
		}
		if i, ok := col["category"]; ok && i < len(rec) {
			w.Category = strings.TrimSpace(rec[i])
		}
		out = append(out, w)
	}
	return out, nil
}

// siteLabels returns the registrable label of each website (the label before
// the top-level domain, without "www.").
func siteLabels(sites []website) []string {
	var out []string
	for _, w := range sites {
		host := strings.ToLower(w.URL)
		for _, p := range []string{"https://", "http://"} {
			host = strings.TrimPrefix(host, p)
		}
		host, _, _ = strings.Cut(host, "/")
		host = strings.TrimPrefix(host, "www.")
		parts := strings.Split(host, ".")
		if len(parts) >= 2 && parts[len(parts)-2] != "" {
			out = append(out, parts[len(parts)-2])
		}
	}
	return out
}

func readLines(fsys fs.FS, name string) ([]string, error) {
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out, nil
}

var mailDomainRe = regexp.MustCompile(`(?i)[a-z0-9._%+-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)`)

// readMailDomains returns the domains of the e-mail addresses in the mailbox
// seed data, lower case, most used first (ties by name).
func readMailDomains(fsys fs.FS) ([]string, error) {
	data, err := fs.ReadFile(fsys, inboxesYML)
	if err != nil {
		return nil, err
	}
	count := map[string]int{}
	for _, m := range mailDomainRe.FindAllStringSubmatch(string(data), -1) {
		count[strings.ToLower(m[1])]++
	}
	out := sortedKeys(count)
	sort.SliceStable(out, func(i, j int) bool { return count[out[i]] > count[out[j]] })
	return out, nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
