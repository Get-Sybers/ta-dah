package tadah

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var regexpGUID = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

// The test binary stands in for slopmop when TADAH_FAKE_SLOPMOP names a fixture:
// it writes that file as exposure.csv into the -outdir it is given, as the real
// one does, so the tests run the same way on every OS.
func TestMain(m *testing.M) {
	if fixture := os.Getenv("TADAH_FAKE_SLOPMOP"); fixture != "" {
		args := os.Args[1:]
		out := ""
		for i, a := range args {
			if a == "-outdir" && i+1 < len(args) {
				out = args[i+1]
			}
		}
		if out == "" || os.MkdirAll(out, 0o755) != nil {
			os.Exit(2)
		}
		data, err := os.ReadFile(fixture)
		if err != nil || os.WriteFile(filepath.Join(out, "exposure.csv"), data, 0o644) != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// exposure.csv as slopMop writes it for the sample: the columns, a value in
// base64 with what it decodes to, a JWT whose decoded column is a summary, and
// a hash.
const slopFixture = `kind,value,decoded,account,form,service,seen,severity,count,files
password,Zx9!qT7#mP2w,,svc_app,password,,collected,high,1,app.json:17
password,Rt4,,reportuser,password,,collected,high,1,app.ini:4
password,UHIwZERiUEBzc3cwcmQyMDI0,Pr0dDbP@ssw0rd2024,,password,,collected,high,1,secret.yaml:4
password,eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl,sub=x,x,token,,collected,high,1,token.txt:1
password,aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0,,,hash,,collected,high,1,dump.txt:1
username,svc_app,,,,,collected,medium,1,app.json:17
username,sa,,,,,collected,medium,1,deploy.xml:1
username,mailer@acmewidgets.com,,,,,collected,medium,1,app.json:17
email,mailer@acmewidgets.com,,,,,collected,medium,1,"app.json, app.json:17"
tenant,6f1d2c3b-4a5e-4f60-8b7c-9d0e1f2a3b4c,,,,Microsoft 365,collected,medium,1,app.json:17
tenant,contoso.onmicrosoft.com,,,,Microsoft 365,collected,medium,1,app.json:18
apikey,AKIAIOSFODNN7EXAMPLE,,,key,AWS,collected,high,2,"app.json:17, app.json"
device,db01.acmewidgets.com,,,,,collected,low,1,app.ini:2
device,DC01,,,,,collected,low,1,hosts.csv:2
ip,10.20.30.40,,,,,collected,low,1,deploy.xml
sshkey,OPENSSH PRIVATE KEY,,,private key,,collected,high,1,id.pem:1
`

func TestSlopmopCategories(t *testing.T) {
	core, _ := testCore(t)
	sc := core.slop
	for _, c := range []struct{ kind, form, value, decoded, cat, want string }{
		{"password", "password", "Zx9!qT7#mP2w", "", "password", "Zx9!qT7#mP2w"},
		{"password", "password", "UHIwZERiUEBzc3cwcmQyMDI0", "Pr0dDbP@ssw0rd2024", "password", "Pr0dDbP@ssw0rd2024"},
		{"password", "token", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln", "sub=x", "password", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"},
		{"password", "password", "Rt4", "", "", ""},
		{"password", "hash", "aad3b435b51404eeaad3b435b51404ee", "", "", ""},
		{"username", "", "svc_app", "", "username", "svc_app"},
		{"username", "", "sa", "", "", ""},
		{"username", "", "mailer@acmewidgets.com", "", "email", "mailer@acmewidgets.com"},
		{"tenant", "", "6f1d2c3b-4a5e-4f60-8b7c-9d0e1f2a3b4c", "", "guid", "6f1d2c3b-4a5e-4f60-8b7c-9d0e1f2a3b4c"},
		{"tenant", "", "contoso.onmicrosoft.com", "", "domain", "contoso.onmicrosoft.com"},
		{"device", "", "DC01", "", "hostname", "DC01"},
		{"device", "", "db01.acmewidgets.com", "", "domain", "db01.acmewidgets.com"},
		{"apikey", "key", "AKIAIOSFODNN7EXAMPLE", "", "api_key", "AKIAIOSFODNN7EXAMPLE"},
		{"sshkey", "private key", "OPENSSH PRIVATE KEY", "", "", ""},
		{"ip", "", "10.20.30.40", "", "ipv4", "10.20.30.40"},
	} {
		cat, v, ok := sc.slopCategory(c.kind, c.form, c.value, c.decoded)
		if c.cat == "" {
			if ok {
				t.Errorf("%s %q was taken as %s", c.kind, c.value, cat)
			}
			continue
		}
		if !ok || cat != c.cat || v != c.want {
			t.Errorf("%s %q: %s %q %v, want %s %q", c.kind, c.value, cat, v, ok, c.cat, c.want)
		}
	}
}

func TestSlopmopImportAndPipeline(t *testing.T) {
	ws := newTestWS(t, `{"terms":[],"keep":[]}`)
	dir := filepath.Join(t.TempDir(), "slop")
	must(t, os.MkdirAll(dir, 0o755))
	must(t, os.WriteFile(filepath.Join(dir, "exposure.csv"), []byte(slopFixture), 0o644))
	in := filepath.Join(t.TempDir(), "in")
	files := map[string][]byte{
		"app.json":   []byte("{\"user\": \"svc_app\", \"password\": \"Zx9!qT7#mP2w\", \"mail\": \"mailer@acmewidgets.com\",\n \"tenant\": \"6f1d2c3b-4a5e-4f60-8b7c-9d0e1f2a3b4c\", \"t2\": \"contoso.onmicrosoft.com\"}\n"),
		"app.ini":    []byte("host = db01.acmewidgets.com\n"),
		"hosts.csv":  []byte("name,ip\nDC01,10.20.30.40\n"),
		"deploy.xml": []byte("<c server=\"10.20.30.40\" user=\"sa\"/>\n"),
	}
	writeTree(t, in, files)
	w := []string{"--workspace", ws}
	run(t, 0, append([]string{"scan", in, "--from-slopmop", dir}, w...)...)

	feat := func(cat string) string { return string(read(t, filepath.Join(ws, "features", cat+".txt"))) }
	if f := feat("username"); !strings.Contains(f, "app.json\tL17\tslopmop:username\tsvc_app\t") || strings.Contains(f, "\tsa\t") {
		t.Errorf("username features:\n%s", f)
	}
	if f := feat("guid"); !strings.Contains(f, "6f1d2c3b-4a5e-4f60-8b7c-9d0e1f2a3b4c") {
		t.Errorf("guid features:\n%s", f)
	}
	if f := feat("hostname"); !strings.Contains(f, "hosts.csv\tL2\tslopmop:device\tDC01") {
		t.Errorf("hostname features:\n%s", f)
	}
	if f := feat("email"); strings.Count(f, "\tmailer@acmewidgets.com\t") != 4 { // slopMop's email row in two places, its username row, and the built-in scan
		t.Errorf("email features:\n%s", f)
	}

	out, back := filepath.Join(t.TempDir(), "out"), filepath.Join(t.TempDir(), "back")
	run(t, 0, append([]string{"map"}, w...)...)
	run(t, 0, append([]string{"apply", in, out}, w...)...)
	run(t, 0, append([]string{"restore", out, back}, w...)...)
	got := string(read(t, filepath.Join(out, "app.json")))
	for _, real := range []string{"svc_app", "Zx9!qT7#mP2w", "mailer@acmewidgets.com", "6f1d2c3b-4a5e-4f60-8b7c-9d0e1f2a3b4c", "contoso"} {
		if strings.Contains(got, real) {
			t.Errorf("app.json still holds %q:\n%s", real, got)
		}
	}
	if !strings.Contains(got, "\"sa\"") && !strings.Contains(string(read(t, filepath.Join(out, "deploy.xml"))), `user="sa"`) {
		t.Error("the generic account sa was anonymised")
	}
	for name, want := range files {
		if !bytes.Equal(read(t, filepath.Join(back, name)), want) {
			t.Errorf("%s did not restore", name)
		}
	}
	run(t, 0, append([]string{"verify", out}, w...)...)

	// a fake GUID is still a UUID with the version and variant of the real one
	g := regexpGUID.FindString(got)
	if g == "" || g[14] != '4' || !strings.ContainsRune("89ab", rune(g[19])) {
		t.Errorf("the tenant became %q, which is not a version 4 UUID", g)
	}
}

func TestSlopmopRunsTheBinary(t *testing.T) {
	ws := newTestWS(t, `{"terms":[],"keep":[]}`)
	fixture := filepath.Join(t.TempDir(), "exposure.csv")
	must(t, os.WriteFile(fixture, []byte(slopFixture), 0o644))
	self, err := os.Executable()
	must(t, err)
	t.Setenv("TADAH_SLOPMOP", self)
	t.Setenv("TADAH_FAKE_SLOPMOP", fixture)
	in := filepath.Join(t.TempDir(), "in")
	writeTree(t, in, map[string][]byte{"app.json": []byte("{\"user\": \"svc_app\"}\n")})
	_, stderr := run(t, 0, "scan", in, "--slopmop", "--workspace", ws)
	if !strings.Contains(stderr, "running ") || !strings.Contains(stderr, "-outdir") {
		t.Errorf("stderr: %s", stderr)
	}
	if !strings.Contains(string(read(t, filepath.Join(ws, "features", "username.txt"))), "svc_app") {
		t.Error("the username slopmop found was not taken")
	}
	// a file is not a directory slopmop can read; a missing binary is an error, not a crash
	f := filepath.Join(in, "app.json")
	run(t, 2, "scan", f, "--slopmop", "--workspace", ws)
	t.Setenv("TADAH_SLOPMOP", filepath.Join(t.TempDir(), "nope"))
	run(t, 1, "scan", in, "--slopmop", "--workspace", ws)
	run(t, 1, "scan", "--from-slopmop", t.TempDir(), "--workspace", ws) // no exposure.csv there
}
