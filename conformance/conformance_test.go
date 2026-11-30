// Package conformance proves the tadah binary implements core/SPEC.md: every
// case under cases/ must reproduce expected/ exactly (feature files and output
// trees byte for byte, vaults semantically).
//
//	go test ./conformance              # check
//	go test ./conformance -update      # rewrite expectations after an intended change, then review git diff
package conformance

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/Get-Sybers/ta-dah/internal/tadah"
)

var update = flag.Bool("update", false, "rewrite expected outputs from the current build")

func TestMain(m *testing.M) {
	// The tests use the core embedded in the binary; ignore any local overrides.
	os.Unsetenv("TADAH_CORE")
	os.Unsetenv("TADAH_WORKSPACE")
	os.Exit(m.Run())
}

type result struct {
	code           int
	stdout, stderr string
}

func tadahRun(args ...string) result {
	var o, e bytes.Buffer
	code := tadah.Run(args, &o, &e)
	return result{code, o.String(), e.String()}
}

// must runs tadah and fails the test unless it exits with want.
func must(t *testing.T, want int, args ...string) result {
	t.Helper()
	r := tadahRun(args...)
	if r.code != want {
		t.Fatalf("tadah %s: exit %d, want %d\nstderr:\n%s", strings.Join(args, " "), r.code, want, r.stderr)
	}
	return r
}

// ---------------------------------------------------------------------------
// file helpers

func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func readTree(t *testing.T, root string) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		data, err := os.ReadFile(p)
		files[filepath.ToSlash(rel)] = data
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// expectTree requires actual to match expected byte for byte (or, with
// -update, replaces expected with actual).
func expectTree(t *testing.T, expected, actual string) {
	t.Helper()
	if *update {
		if err := os.RemoveAll(expected); err != nil {
			t.Fatal(err)
		}
		copyTree(t, actual, expected)
		return
	}
	want, got := readTree(t, expected), readTree(t, actual)
	var problems []string
	for name, w := range want {
		g, ok := got[name]
		switch {
		case !ok:
			problems = append(problems, "missing "+name)
		case !bytes.Equal(w, g):
			problems = append(problems, "differs "+name+firstDiff(w, g))
		}
	}
	for name := range got {
		if _, ok := want[name]; !ok {
			problems = append(problems, "unexpected "+name)
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		t.Errorf("%s does not match %s:\n  %s", actual, expected, strings.Join(problems, "\n  "))
	}
}

func firstDiff(want, got []byte) string {
	wl, gl := bytes.Split(want, []byte("\n")), bytes.Split(got, []byte("\n"))
	for i := 0; i < len(wl) || i < len(gl); i++ {
		var w, g []byte
		if i < len(wl) {
			w = wl[i]
		}
		if i < len(gl) {
			g = gl[i]
		}
		if !bytes.Equal(w, g) {
			return fmt.Sprintf(" (line %d)\n      want %q\n      got  %q", i+1, w, g)
		}
	}
	return ""
}

func expectFile(t *testing.T, expected string, got []byte) {
	t.Helper()
	if *update {
		if err := os.MkdirAll(filepath.Dir(expected), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(expected, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(expected)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, got) {
		t.Errorf("%s differs%s", expected, firstDiff(want, got))
	}
}

func loadJSON(t *testing.T, path string) any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return v
}

func canonicalJSON(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// expectJSON compares JSON semantically (key order and formatting may differ).
func expectJSON(t *testing.T, expected, actual string, normalize func(any) any) {
	t.Helper()
	got := loadJSON(t, actual)
	if normalize != nil {
		got = normalize(got)
	}
	if *update {
		expectFile(t, expected, canonicalJSON(got))
		return
	}
	want := loadJSON(t, expected)
	if normalize != nil {
		want = normalize(want)
	}
	if !reflect.DeepEqual(want, got) {
		t.Errorf("%s does not match %s%s", actual, expected, firstDiff(canonicalJSON(want), canonicalJSON(got)))
	}
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// ---------------------------------------------------------------------------
// tests

func TestCLI(t *testing.T) {
	ws := filepath.Join(t.TempDir(), "ws")
	if r := tadahRun("--help"); r.code != 0 || !strings.Contains(r.stdout, "usage: tadah") {
		t.Errorf("--help: exit %d, stdout %q", r.code, r.stdout)
	}
	must(t, 2, "frobnicate")
	must(t, 0, "init", "--workspace", ws)
	key, err := os.ReadFile(filepath.Join(ws, "key"))
	if err != nil || !regexp.MustCompile(`^[0-9a-f]{64}\n$`).Match(key) {
		t.Errorf("init key = %q, %v", key, err)
	}
	for _, f := range []string{".gitignore", "config.json", "terms.json", "canaries.json", "vault.json"} {
		if st, err := os.Stat(filepath.Join(ws, f)); err != nil || st.Size() == 0 {
			t.Errorf("init did not write %s", f)
		}
	}
	must(t, 0, "--workspace", ws, "init") // options before the command work too
	if again, _ := os.ReadFile(filepath.Join(ws, "key")); !bytes.Equal(key, again) {
		t.Error("init overwrote the key")
	}
	must(t, 1, "scan", filepath.Join("cases", "basic", "input"), "--workspace", filepath.Join(t.TempDir(), "nope"))
}

func TestCases(t *testing.T) {
	entries, err := os.ReadDir("cases")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			name := e.Name()
			t.Run(name, func(t *testing.T) { runCase(t, filepath.Join("cases", name)) })
		}
	}
}

func runCase(t *testing.T, dir string) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "ws")
	exp := filepath.Join(dir, "expected")
	input := filepath.Join(dir, "input")
	copyTree(t, filepath.Join(dir, "workspace"), ws)
	w := []string{"--workspace", ws}

	scan := append([]string{"scan"}, w...)
	if exists(input) {
		scan = append(scan, input)
	}
	if be := filepath.Join(dir, "bulk_extractor"); exists(be) {
		scan = append(scan, "--from-bulk-extractor", be)
	}
	if sm := filepath.Join(dir, "slopmop"); exists(sm) {
		scan = append(scan, "--from-slopmop", sm)
	}
	must(t, 0, scan...)
	expectTree(t, filepath.Join(exp, "features"), filepath.Join(ws, "features"))

	must(t, 0, append([]string{"map"}, w...)...)
	expectJSON(t, filepath.Join(exp, "vault.json"), filepath.Join(ws, "vault.json"), nil)
	vault1 := canonicalJSON(loadJSON(t, filepath.Join(ws, "vault.json")))
	must(t, 0, append([]string{"map"}, w...)...)
	if !bytes.Equal(vault1, canonicalJSON(loadJSON(t, filepath.Join(ws, "vault.json")))) {
		t.Error("a second map changed the vault")
	}
	if !exists(input) {
		return
	}

	out, back := filepath.Join(tmp, "out"), filepath.Join(tmp, "back")
	must(t, 0, append([]string{"apply", input, out}, w...)...)
	expectTree(t, filepath.Join(exp, "output"), out)
	must(t, 1, append([]string{"apply", input, out}, w...)...) // never overwrite an existing output
	must(t, 0, append([]string{"restore", out, back}, w...)...)
	expectTree(t, filepath.Join(exp, "restored"), back)

	r := must(t, 1, append([]string{"verify", input}, w...)...)
	expectFile(t, filepath.Join(exp, "verify.txt"), []byte(r.stdout))

	// ADVERSARIAL cases glue values together (a@b.com@c.org), so substitutions can
	// create new value-shaped strings; skip the checks that assume realistic data.
	if exists(filepath.Join(dir, "ADVERSARIAL")) {
		return
	}
	must(t, 0, append([]string{"verify", out}, w...)...)
	vault2 := canonicalJSON(loadJSON(t, filepath.Join(ws, "vault.json")))
	must(t, 0, append([]string{"scan", out}, w...)...)
	must(t, 0, append([]string{"map"}, w...)...)
	if !bytes.Equal(vault2, canonicalJSON(loadJSON(t, filepath.Join(ws, "vault.json")))) {
		t.Error("re-scanning the anonymised output produced new mappings (not idempotent)")
	}
}

func TestRun(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "ws")
	copyTree(t, filepath.Join("cases", "basic", "workspace"), ws)
	input := filepath.Join("cases", "basic", "input")
	must(t, 0, "run", input, filepath.Join(tmp, "out"), "--workspace", ws)
	if !*update {
		expectTree(t, filepath.Join("cases", "basic", "expected", "output"), filepath.Join(tmp, "out"))
	}
	single := filepath.Join(tmp, "billing.py")
	must(t, 0, "apply", filepath.Join(input, "src", "billing.py"), single, "--workspace", ws)
	got, _ := os.ReadFile(single)
	want, _ := os.ReadFile(filepath.Join("cases", "basic", "expected", "output", "src", "billing.py"))
	if !*update && !bytes.Equal(want, got) {
		t.Errorf("single-file apply differs%s", firstDiff(want, got))
	}
}

// TestCoreOverride checks --core reads rules from disk instead of the embedded copy.
func TestCoreOverride(t *testing.T) {
	if *update {
		t.Skip("nothing to update")
	}
	ws := filepath.Join(t.TempDir(), "ws")
	copyTree(t, filepath.Join("cases", "basic", "workspace"), ws)
	must(t, 0, "scan", filepath.Join("cases", "basic", "input"), "--workspace", ws, "--core", filepath.Join("..", "core"))
	expectTree(t, filepath.Join("cases", "basic", "expected", "features"), filepath.Join(ws, "features"))
	must(t, 1, "scan", filepath.Join("cases", "basic", "input"), "--workspace", ws, "--core", t.TempDir())
}

// mockCanarytokens stands in for the canarytokens /generate API (shapes as in
// thinkst/canarytokens canarytokens/models/*.py). Values are deterministic and
// deliberately do not look like real credentials.
func mockCanarytokens(t *testing.T) (*httptest.Server, func() [][]byte) {
	var mu sync.Mutex
	var log [][]byte
	n := 0
	reply := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/d3aece8093b71007b5ccfedad91ebb11/generate" {
			reply(w, 404, map[string]any{"detail": "Not Found"})
			return
		}
		if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
			reply(w, 422, map[string]any{"detail": "expected application/json"})
			return
		}
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		json.Unmarshal(body, &req)
		mu.Lock()
		defer mu.Unlock()
		log = append(log, body)
		email, _ := req["email"].(string)
		webhook, _ := req["webhook_url"].(string)
		if memo, _ := req["memo"].(string); memo == "" {
			reply(w, 400, map[string]any{"error": "2", "error_message": "No memo supplied"})
			return
		}
		if email == "" && webhook == "" {
			reply(w, 400, map[string]any{"error": "1", "error_message": "Malformed request, invalid data supplied."})
			return
		}
		n++
		token := fmt.Sprintf("mocktoken%04d", n)
		kind, _ := req["token_type"].(string)
		resp := map[string]any{"token": token, "hostname": token + ".canarytokens.invalid",
			"token_url":  "http://canarytokens.invalid/static/" + token + "/index.html",
			"auth_token": fmt.Sprintf("mockauth%04d", n), "email": email, "webhook_url": "",
			"url_components": nil, "error": nil, "error_message": nil, "token_type": kind}
		switch kind {
		case "aws_keys":
			resp["aws_access_key_id"] = fmt.Sprintf("AKIA-MOCK-%06d", n)
			resp["aws_secret_access_key"] = fmt.Sprintf("mock-canary-secret-%06d", n)
			resp["region"], resp["output"] = "us-east-2", "json"
		case "smtp":
			resp["unique_email"] = token + "@canarytokens.invalid"
		case "dns", "web":
		default:
			n--
			reply(w, 400, map[string]any{"error": "1", "error_message": "Malformed request, invalid data supplied."})
			return
		}
		reply(w, 200, resp)
	}))
	t.Cleanup(srv.Close)
	return srv, func() [][]byte { mu.Lock(); defer mu.Unlock(); return append([][]byte(nil), log...) }
}

var serverRe = regexp.MustCompile(`^https?://[^/]+`)

// normalizeCanaries drops the volatile timestamp and the mock server's address.
func normalizeCanaries(v any) any {
	m, _ := v.(map[string]any)
	tokens, _ := m["tokens"].([]any)
	for _, tok := range tokens {
		tm, _ := tok.(map[string]any)
		delete(tm, "created")
		for _, k := range []string{"server", "manage_url"} {
			if s, ok := tm[k].(string); ok {
				tm[k] = serverRe.ReplaceAllString(s, "SERVER")
			}
		}
	}
	return v
}

func TestMint(t *testing.T) {
	srv, requests := mockCanarytokens(t)
	ws := filepath.Join(t.TempDir(), "ws")
	w := []string{"--workspace", ws}
	must(t, 0, append([]string{"init"}, w...)...)
	must(t, 0, append([]string{"mint", "--kind", "aws_keys", "--email", "ops@tadah.example", "--server", srv.URL}, w...)...)
	must(t, 0, append([]string{"mint", "--kind", "dns", "--email", "ops@tadah.example", "--server", srv.URL}, w...)...)
	must(t, 0, append([]string{"mint", "--kind", "web", "--webhook", "https://hooks.tadah.example/x", "--memo", "release 42", "--server", srv.URL}, w...)...)
	must(t, 0, append([]string{"mint", "--kind", "smtp", "--count", "2", "--email", "ops@tadah.example", "--server=" + srv.URL}, w...)...)
	must(t, 1, append([]string{"mint", "--kind", "credit_card_v2", "--email", "ops@tadah.example", "--server", srv.URL}, w...)...)
	must(t, 2, append([]string{"mint", "--kind", "dns", "--server", srv.URL}, w...)...)
	expectJSON(t, filepath.Join("mint", "canaries.json"), filepath.Join(ws, "canaries.json"), normalizeCanaries)

	// the request bodies tadah sent, compared semantically line by line
	var got []any
	var lines []byte
	for _, body := range requests() {
		var v any
		if err := json.Unmarshal(body, &v); err != nil {
			t.Fatalf("mint sent invalid JSON %q", body)
		}
		got = append(got, v)
		c, _ := json.Marshal(v)
		lines = append(append(lines, c...), '\n')
	}
	path := filepath.Join("mint", "requests.jsonl")
	if *update {
		expectFile(t, path, lines)
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var want []any
	for _, l := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		var v any
		if err := json.Unmarshal(l, &v); err != nil {
			t.Fatal(err)
		}
		want = append(want, v)
	}
	if !reflect.DeepEqual(want, got) {
		t.Errorf("mint requests differ:\nwant %v\ngot  %v", want, got)
	}
}
