package tadah

// slopMop import (SPEC §4.9). slopMop (github.com/Get-Sybers/slopMop) reads the
// files of an investigation without running anything, and lists the secrets,
// accounts, tenants, hosts and addresses they hold in exposure.csv, with what a
// value is once it is decoded. ta-dah takes that list as one more recorder, as
// it takes bulk_extractor's: the rows become features, and the built-in scan and
// the other recorders add theirs.

import (
	"bytes"
	"encoding/csv"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

type slopRoute struct {
	kind     string
	match    *regexp.Regexp
	category string
}

type slopConfig struct {
	kinds      map[string]string // exposure kind -> category
	routes     []slopRoute       // by the shape of the value; the first that matches wins
	minLength  map[string]int    // by exposure kind: shorter values are not taken
	skipForms  map[string]bool   // forms of a value ta-dah cannot give a fake of the same shape
	decodedNot []string          // a value with one of these prefixes has a summary, not text, in decoded
}

func (core *Core) loadSlopmop() {
	cfg := getObj(core.ruleset, "slopmop")
	sc := &slopConfig{kinds: map[string]string{}, minLength: map[string]int{}, skipForms: map[string]bool{}}
	for k, v := range getObj(cfg, "kinds") {
		cat, _ := v.(string)
		if core.categories[cat] == nil {
			panic(errorf("slopmop: kind %s maps to unknown category %q", k, cat))
		}
		sc.kinds[k] = cat
	}
	routes, _ := cfg["routes"].([]any)
	for _, x := range routes {
		r, _ := x.(map[string]any)
		cat := getStr(r, "category", "")
		if core.categories[cat] == nil {
			panic(errorf("slopmop: a route names unknown category %q", cat))
		}
		sc.routes = append(sc.routes, slopRoute{getStr(r, "kind", ""), compileRe(getStr(r, "match", "")), cat})
	}
	for k, v := range getObj(cfg, "min_length") {
		if f, ok := v.(float64); ok {
			sc.minLength[k] = int(f)
		}
	}
	for _, f := range getStrList(cfg, "skip_forms") {
		sc.skipForms[f] = true
	}
	sc.decodedNot = getStrList(cfg, "decoded_not")
	core.slop = sc
}

// slopCategory is the category of one row, and the value to take from it.
func (sc *slopConfig) slopCategory(kind, form, value, decoded string) (cat, v string, ok bool) {
	if sc == nil || sc.skipForms[form] {
		return "", "", false
	}
	v = value
	if decoded != "" {
		text := true
		for _, p := range sc.decodedNot {
			if strings.HasPrefix(value, p) {
				text = false
			}
		}
		if text && kind == "password" {
			v = decoded
		}
	}
	if len(v) < sc.minLength[kind] {
		return "", "", false
	}
	for _, r := range sc.routes {
		if r.kind == kind && r.match.MatchString(v) {
			return r.category, v, true
		}
	}
	cat, ok = sc.kinds[kind]
	return cat, v, ok
}

// importSlopmop reads slopMop's exposure.csv from dir (SPEC §4.9): each value
// becomes a feature in each file it was seen in.
func importSlopmop(core *Core, ws *Workspace, dir string, wkeep map[string]bool) []record {
	path := filepath.Join(dir, "exposure.csv")
	if !isFile(path) {
		panic(errorf("no exposure.csv in %s: is it the output of slopmop report?", dir))
	}
	rd := csv.NewReader(bytes.NewReader(readBytes(path)))
	rd.FieldsPerRecord = -1
	rd.LazyQuotes = true
	head, err := rd.Read()
	if err != nil {
		panic(errorf("%s: %v", path, err))
	}
	col := map[string]int{}
	for i, h := range head {
		col[h] = i
	}
	for _, need := range []string{"kind", "value", "files"} {
		if _, ok := col[need]; !ok {
			panic(errorf("%s has no %q column: is it slopMop's exposure.csv?", path, need))
		}
	}
	get := func(row []string, name string) string {
		if i, ok := col[name]; ok && i < len(row) {
			return row[i]
		}
		return ""
	}
	var recs []record
	skipped := 0
	for {
		row, err := rd.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			panic(errorf("%s: %v", path, err))
		}
		kind, form := get(row, "kind"), get(row, "form")
		cat, value, ok := core.slop.slopCategory(kind, form, get(row, "value"), get(row, "decoded"))
		if !ok || value == "" || !isSafeValue([]byte(value)) {
			skipped++
			continue
		}
		c := core.categories[cat]
		v := []byte(value)
		if c == nil || !c.enabled || len(v) < c.minLen || !validate(c.validator, v) || wkeep[string(lowerBytes(v))] || core.keep(c, v) {
			skipped++
			continue
		}
		for _, place := range strings.Split(get(row, "files"), ", ") {
			file, line := place, "0"
			if i := strings.LastIndexByte(place, ':'); i > 0 {
				if _, err := strconv.Atoi(place[i+1:]); err == nil {
					file, line = place[:i], place[i+1:]
				}
			}
			if file == "" {
				continue
			}
			recs = append(recs, record{cat, []byte(filepath.ToSlash(file)), []byte("L" + line),
				[]byte("slopmop:" + kind), v, []byte("slopmop " + kind + " " + form)})
		}
	}
	if skipped > 0 {
		ws.warn("slopmop: %d exposure row(s) were not taken (too short, no matching category, or already a fake)", skipped)
	}
	return recs
}

// runSlopmop is --slopmop: slopmop report on INPUT, its output in the workspace.
// slopMop never runs, changes or writes into what it reads.
func runSlopmop(ws *Workspace, input string) string {
	if input == "" {
		panic(usagef("--slopmop needs INPUT"))
	}
	exe := os.Getenv("TADAH_SLOPMOP")
	if exe == "" {
		var err error
		if exe, err = exec.LookPath("slopmop"); err != nil {
			panic(errorf("slopmop is not on PATH (see github.com/Get-Sybers/slopMop; or set TADAH_SLOPMOP)"))
		}
	}
	out := ws.p("slopmop")
	if exists(out) {
		if err := os.RemoveAll(out); err != nil {
			panic(errorf("%v", err))
		}
	}
	args := []string{"-inputdir", input, "report", "-outdir", out, "-progress", "hidden"}
	ws.warn("running %s", strings.Join(append([]string{exe}, args...), " "))
	cmd := exec.Command(exe, args...)
	cmd.Stdout, cmd.Stderr = io.Discard, ws.stderr // the report holds the values as they stand: it is not shown
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			panic(errorf("slopmop failed with status %d", ee.ExitCode()))
		}
		panic(errorf("slopmop failed: %v", err))
	}
	return out
}
