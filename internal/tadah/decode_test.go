package tadah

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

// ---------------------------------------------------------------------------
// helpers

func testCore(t *testing.T) (*Core, *Workspace) {
	t.Helper()
	t.Setenv("TADAH_CORE", "")
	t.Setenv("TADAH_WORKSPACE", "")
	ws := newWorkspace(filepath.Join(t.TempDir(), "ws"), io.Discard, io.Discard)
	return loadCore(findCore(""), ws), ws
}

// newTestWS makes a workspace with a fixed key and the given terms.json.
func newTestWS(t *testing.T, terms string) string {
	t.Helper()
	t.Setenv("TADAH_CORE", "")
	t.Setenv("TADAH_WORKSPACE", "")
	ws := filepath.Join(t.TempDir(), "ws")
	run(t, 0, "init", "--workspace", ws)
	must(t, os.WriteFile(filepath.Join(ws, "key"), []byte(strings.Repeat("0123456789abcdef", 4)+"\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(ws, "terms.json"), []byte(terms), 0o644))
	return ws
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func run(t *testing.T, want int, args ...string) (stdout, stderr string) {
	t.Helper()
	var o, e bytes.Buffer
	if code := Run(args, &o, &e); code != want {
		t.Fatalf("tadah %s: exit %d, want %d\n%s", strings.Join(args, " "), code, want, e.String())
	}
	return o.String(), e.String()
}

func writeTree(t *testing.T, root string, files map[string][]byte) {
	t.Helper()
	for name, data := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		must(t, os.MkdirAll(filepath.Dir(p), 0o755))
		must(t, os.WriteFile(p, data, 0o644))
	}
}

func read(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	must(t, err)
	return b
}

func b64(s string) string  { return base64.StdEncoding.EncodeToString([]byte(s)) }
func b64u(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
func ps64(s string) string {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[2*i:], u)
	}
	return base64.StdEncoding.EncodeToString(out)
}

// ---------------------------------------------------------------------------
// codecs

func TestBase64RoundTrip(t *testing.T) {
	core, _ := testCore(t)
	d := &decoder{text: "plain", codec: codecs["base64"]}
	texts := []string{
		"john.smith@acmewidgets.com is the owner of prdsql01",
		"a line\nand another line with 12345 digits\n",
		"ünïcode text is fine: José Müller works at Acme",
	}
	for _, text := range texts {
		for _, enc := range []string{
			base64.StdEncoding.EncodeToString([]byte(text)),
			base64.RawStdEncoding.EncodeToString([]byte(text)),
			base64.RawURLEncoding.EncodeToString([]byte(text)),
			base64.URLEncoding.EncodeToString([]byte(text)),
		} {
			got, re, ok := codecs["base64"].decode(d, &core.decode, []byte(enc))
			if !ok {
				t.Errorf("%q was not decoded", enc)
				continue
			}
			if string(got) != text {
				t.Errorf("%q decoded to %q", enc, got)
			}
			back, ok := re(got)
			if !ok || string(back) != enc {
				t.Errorf("%q re-encoded unchanged text as %q", enc, back)
			}
			// a changed text is encoded in the same form, and decodes back to it
			changed := strings.ReplaceAll(text, "john", "a-much-longer-name")
			back, ok = re([]byte(changed))
			if !ok {
				t.Fatalf("%q: no re-encoding", enc)
			}
			again, _, ok := codecs["base64"].decode(d, &core.decode, back)
			if !ok || string(again) != changed {
				t.Errorf("%q: changed text came back as %q", enc, again)
			}
			if strings.HasSuffix(enc, "=") != bytes.HasSuffix(back, []byte("=")) && len(changed)%3 != 0 && len(text)%3 != 0 {
				t.Errorf("%q: padding style changed in %q", enc, back)
			}
		}
	}
}

func TestBase64RejectsWhatIsNotText(t *testing.T) {
	core, _ := testCore(t)
	d := &decoder{text: "plain", codec: codecs["base64"]}
	rng := rand.New(rand.NewSource(7))
	reject := []string{
		base64.StdEncoding.EncodeToString([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0x0d, 'I', 'H', 'D', 'R'}),
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",         // zero bytes
		"ThisIsALongCamelCaseIdentifierName",       // an identifier, not base64 of text
		"da39a3ee5e6b4b0d3255bfef95601890afd80709", // a SHA-1
		"YWJj=ZGVm",               // padding in the middle
		"YW-j+ZGVmZ2hpamtsbW5v",   // both alphabets
		"YWJjZGVmZ2hpamtsbW5vcA=", // wrong padding for its length
	}
	for i := 0; i < 50; i++ {
		raw := make([]byte, 24)
		rng.Read(raw)
		reject = append(reject, base64.StdEncoding.EncodeToString(raw))
	}
	for _, tok := range reject {
		if text, _, ok := codecs["base64"].decode(d, &core.decode, []byte(tok)); ok {
			t.Errorf("%q was taken for text: %q", tok, text)
		}
	}
	// non-canonical trailing bits cannot be written back the way they were
	if _, _, ok := codecs["base64"].decode(d, &core.decode, []byte("aGVsbG8gd29ybGQ=")); !ok {
		t.Error("canonical base64 of hello world was refused")
	}
	if _, _, ok := codecs["base64"].decode(d, &core.decode, []byte("aGVsbG8gd29ybGR=")); ok {
		t.Error("non-canonical trailing bits were accepted")
	}
}

func TestBase64UTF16AndCompressed(t *testing.T) {
	core, _ := testCore(t)
	ps := &decoder{text: "utf16le", codec: codecs["base64"]}
	cmd := "Invoke-Command -ComputerName prdsql01.corp.acmewidgets.com -ScriptBlock { whoami }"
	got, re, ok := codecs["base64"].decode(ps, &core.decode, []byte(ps64(cmd)))
	if !ok || string(got) != cmd {
		t.Fatalf("encoded command: %q %v", got, ok)
	}
	if back, ok := re(got); !ok || string(back) != ps64(cmd) {
		t.Errorf("encoded command re-encoded as %q", back)
	}
	// the same bytes are not UTF-8 text, so a decoder for text does not take them
	if _, _, ok := codecs["base64"].decode(&decoder{text: "utf8", codec: codecs["base64"]}, &core.decode, []byte(ps64(cmd))); ok {
		t.Error("UTF-16 was taken as UTF-8")
	}
	// gzip, and a deflate stream without a header
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write([]byte(`{"password":"Sup3rS3cret!","host":"prdsql01.corp.acmewidgets.com"}`))
	zw.Close()
	tok := base64.StdEncoding.EncodeToString(buf.Bytes())
	got, re, ok = codecs["base64"].decode(&decoder{text: "plain", codec: codecs["base64"]}, &core.decode, []byte(tok))
	if !ok || !strings.Contains(string(got), "Sup3rS3cret!") {
		t.Fatalf("gzip: %q %v", got, ok)
	}
	changed := bytes.ReplaceAll(got, []byte("Sup3rS3cret!"), []byte("Xq9mZ2vTn7k!"))
	back, ok := re(changed)
	if !ok {
		t.Fatal("gzip: no re-encoding")
	}
	again, _, ok := codecs["base64"].decode(&decoder{text: "plain", codec: codecs["base64"]}, &core.decode, back)
	if !ok || !bytes.Equal(again, changed) {
		t.Errorf("gzip: %q", again)
	}
	raw, _ := deflate([]byte("net use \\\\dc01\\c$ /user:ACME\\jsmith 'Sup3rS3cret!' and then some more text"), zRaw)
	lit := &decoder{text: "plain", rawDeflate: true, codec: codecs["base64"]}
	if got, _, ok := codecs["base64"].decode(lit, &core.decode, []byte(base64.StdEncoding.EncodeToString(raw))); !ok || !strings.Contains(string(got), "jsmith") {
		t.Errorf("raw deflate: %q %v", got, ok)
	}
	if _, _, ok := codecs["base64"].decode(&decoder{text: "plain", codec: codecs["base64"]}, &core.decode, []byte(base64.StdEncoding.EncodeToString(raw))); ok {
		t.Error("a raw deflate stream was opened by a decoder that does not ask for it")
	}
}

func TestInflateIsBounded(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(bytes.Repeat([]byte("A"), 1<<20))
	zw.Close()
	if _, ok := inflate(buf.Bytes(), zGzip, 1<<16); ok {
		t.Error("a stream that inflates past the limit was accepted")
	}
	if out, ok := inflate(buf.Bytes(), zGzip, 2<<20); !ok || len(out) != 1<<20 {
		t.Error("a stream within the limit was refused")
	}
}

func TestPercentRoundTrip(t *testing.T) {
	core, _ := testCore(t)
	d := &decoder{text: "utf8", codec: codecs["percent"]}
	for _, tok := range []string{"john.smith%40acmewidgets.com", "p%40ss%2Fw0rd", "p%40ss%2fw0rd", "a%20b"} {
		text, re, ok := codecs["percent"].decode(d, &core.decode, []byte(tok))
		if !ok {
			t.Errorf("%q refused", tok)
			continue
		}
		if back, ok := re(text); !ok || string(back) != tok {
			t.Errorf("%q came back as %q", tok, back)
		}
	}
	for _, tok := range []string{"%7Euser", "%41bc", "%zz", "%4", "p%40ss%2Fw0rd%2f"} {
		if text, _, ok := codecs["percent"].decode(d, &core.decode, []byte(tok)); ok {
			t.Errorf("%q was decoded to %q though writing it back would not give %q", tok, text, tok)
		}
	}
}

func TestJWTRoundTrip(t *testing.T) {
	core, _ := testCore(t)
	d := &decoder{codec: codecs["jwt"]}
	tok := b64u(`{"alg":"HS256","typ":"JWT"}`) + "." + b64u(`{"sub":"jsmith","email":"john.smith@acmewidgets.com"}`) + ".c2lnbmF0dXJl"
	text, re, ok := codecs["jwt"].decode(d, &core.decode, []byte(tok))
	if !ok {
		t.Fatal("refused")
	}
	if lines := strings.Split(string(text), "\n"); len(lines) != 3 || lines[2] != "c2lnbmF0dXJl" {
		t.Fatalf("text = %q", text)
	}
	if back, ok := re(text); !ok || string(back) != tok {
		t.Errorf("re-encoded as %q", back)
	}
	for _, bad := range []string{
		b64u(`not json`) + "." + b64u(`{"a":1}`) + ".c2ln",
		b64u(`{"a":1}`) + "." + b64u(`["x"]`) + ".c2ln",
		b64u(`{"a":1}`) + "." + b64u(`{"b":2}`) + ".",
		b64u(`{"a":1}`) + "." + b64u(`{"b":2}`),
	} {
		if _, _, ok := codecs["jwt"].decode(d, &core.decode, []byte(bad)); ok {
			t.Errorf("%q was taken for a JWT", bad)
		}
	}
	// a signature that a substitution leaves with a character it may not hold
	if _, ok := re([]byte("{}\n{}\nab cd")); ok {
		t.Error("a signature with a space was written")
	}
}

// ---------------------------------------------------------------------------
// regions

func TestFindRegions(t *testing.T) {
	core, _ := testCore(t)
	cmd := "net use \\\\dc01.corp.acmewidgets.com\\c$ /user:ACME\\jsmith 'Sup3rS3cret!'"
	doc := "powershell.exe -NoProfile -EncodedCommand " + ps64(cmd) + "\n" +
		"Authorization: Basic " + b64("svc_backup:Backup#2024pw") + "\n" +
		"db_password: " + b64("Pr0dDbP@ssw0rd2024") + "\n" +
		"token=" + b64u(`{"alg":"HS256"}`) + "." + b64u(`{"sub":"jsmith"}`) + ".c2lnbmF0dXJlLXNpZw\n" +
		"link http://x.example/?mail=john.smith%40acmewidgets.com&x=1\n"
	regs := core.findRegions([]byte(doc))
	want := []string{"powershell_encoded", "basic_auth", "secret_field_b64", "jwt", "percent"}
	if len(regs) != len(want) {
		t.Fatalf("%d regions, want %d: %v", len(regs), len(want), regionIDs(regs))
	}
	for i, r := range regs {
		if r.dec.id != want[i] {
			t.Errorf("region %d is %s, want %s", i, r.dec.id, want[i])
		}
		if int(r.start) >= int(r.end) || r.end > len(doc) {
			t.Errorf("region %d has the span %d..%d", i, r.start, r.end)
		}
	}
	if string(regs[0].text) != cmd {
		t.Errorf("the command decoded to %q", regs[0].text)
	}
}

func regionIDs(regs []region) []string {
	var ids []string
	for _, r := range regs {
		ids = append(ids, r.dec.id)
	}
	return ids
}

func TestFindRegionsLeavesOrdinaryTextAlone(t *testing.T) {
	core, _ := testCore(t)
	doc := strings.Join([]string{
		"commit da39a3ee5e6b4b0d3255bfef95601890afd80709",
		"sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"func ThisIsAVeryLongCamelCaseFunctionNameForTesting() {}",
		"path /usr/local/lib/python3.11/site-packages/package/module",
		"https://example.com/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s",
		"uuid 6f1d2c3b-4a5e-4f60-8b7c-9d0e1f2a3b4c",
		"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==",
		"a%20space and 100%25 sure",
		"password: changeme",
	}, "\n")
	if regs := core.findRegions([]byte(doc)); len(regs) != 0 && !onlyBenignPercent(regs) {
		t.Errorf("regions found in ordinary text: %v", regionIDs(regs))
	}
}

func onlyBenignPercent(regs []region) bool {
	for _, r := range regs {
		if r.dec.id != "percent" {
			return false
		}
	}
	return true
}

func TestRegionsNestAndStayInsideTheirDepth(t *testing.T) {
	core, _ := testCore(t)
	inner := "mail john.smith@acmewidgets.com and prdsql01"
	one := b64(inner)
	two := b64("config: " + one)
	three := b64("config: " + two)
	four := b64("config: " + three)
	for name, doc := range map[string]string{"one": one, "two": two, "three": three} {
		texts := core.texts([]byte("x "+doc+" y"), 0)
		found := false
		for _, tx := range texts {
			found = found || strings.Contains(string(tx), "john.smith@acmewidgets.com")
		}
		if !found {
			t.Errorf("%s layer(s): the address was not reached (%d texts)", name, len(texts))
		}
	}
	for _, tx := range core.texts([]byte("x "+four+" y"), 0) {
		if strings.Contains(string(tx), "john.smith@acmewidgets.com") {
			t.Error("a fourth layer was opened though max_depth is 3")
		}
	}
}

func TestRegionCapAndSize(t *testing.T) {
	core, _ := testCore(t)
	core.decode.maxRegions = 5
	var doc strings.Builder
	for i := 0; i < 50; i++ {
		fmt.Fprintf(&doc, "key%d: %s\n", i, b64(fmt.Sprintf("a value number %d with some words in it", i)))
	}
	if n := len(core.findRegions([]byte(doc.String()))); n != 5 {
		t.Errorf("%d regions, want the cap of 5", n)
	}
	core.decode.maxRegions = 2048
	core.decode.maxRegionSize = 40
	if n := len(core.findRegions([]byte("x " + b64(strings.Repeat("some text ", 20)) + " y"))); n != 0 {
		t.Errorf("a region over the size limit was opened (%d)", n)
	}
}

// ---------------------------------------------------------------------------
// files in UTF-16 and UTF-32

func TestFileTextEncodings(t *testing.T) {
	core, _ := testCore(t)
	text := "2025-03-02 user jsmith logged on from 10.20.30.40 host PRDSQL01\r\nnext line é ✓\r\n"
	for _, e := range []*fileEnc{encUTF16LE, encUTF16BE, encUTF32LE, encUTF32BE} {
		data := e.encode([]byte(text))
		got, enc, ok := fileText(core, data)
		if !ok || enc == nil || enc.name != e.name || string(got) != text {
			t.Errorf("%s: %v %v %q", e.name, ok, enc, got)
			continue
		}
		if !bytes.Equal(enc.encode(got), data) {
			t.Errorf("%s did not round-trip", e.name)
		}
	}
	// an odd byte count, or a lone surrogate, is not text in that encoding: binary, as before
	for _, data := range [][]byte{
		{0xFF, 0xFE, 'a', 0, 'b'},
		{0xFF, 0xFE, 0x00, 0xD8, 'a', 0},
		{0xFF, 0xFE, 0x00, 0xDC},
		append([]byte{0xFF, 0xFE}, bytes.Repeat([]byte{0, 0, 0, 0}, 4)...),
	} {
		if text, enc, ok := fileText(core, data); ok && enc != nil && !bytes.Equal(enc.encode(text), data) {
			t.Errorf("%x: opened but does not round-trip", data)
		}
	}
	plain, enc, ok := fileText(core, []byte("hello\x00world"))
	if ok || enc != nil || plain != nil {
		t.Error("a file with a NUL and no byte-order mark must stay binary")
	}
	core.decode.enabled = false
	if _, _, ok := fileText(core, encUTF16LE.encode([]byte(text))); ok {
		t.Error("decoding switched off, yet a UTF-16 file was opened")
	}
}

// ---------------------------------------------------------------------------
// the whole pipeline

const e2eTerms = `{"terms":[
 {"category":"person","values":["John Smith","jsmith","john.smith"]},
 {"category":"hostname","values":["PRDSQL01"]},
 {"category":"username","values":["svc_backup"]}
],"keep":[]}`

func e2eInput(t *testing.T) (string, map[string][]byte) {
	t.Helper()
	cmd := "net use \\\\dc01.corp.acmewidgets.com\\c$ /user:ACME\\jsmith 'Sup3rS3cret!' ; Invoke-Command -ComputerName prdsql01.corp.acmewidgets.com"
	files := map[string][]byte{
		"step01.ps1":  []byte("powershell.exe -NoProfile -EncodedCommand " + ps64(cmd) + "\n"),
		"step02.sh":   []byte("echo " + b64("curl -u admin:Hunter2Hunter2 https://vpn.acmewidgets.com/api && scp backup@10.20.30.40:/data .") + " | base64 -d | bash\n"),
		"secret.yaml": []byte("data:\n  db_password: " + b64("Pr0dDbP@ssw0rd2024") + "\n  db_user: " + b64("john.smith@acmewidgets.com") + "\n  auth: " + b64("jsmith:Sup3rS3cret!") + "\n"),
		"http.log":    []byte("Authorization: Basic " + b64("svc_backup:Backup#2024pw") + "\r\nHost: portal.acmewidgets.com\r\n"),
		"token.txt":   []byte("access_token=" + b64u(`{"alg":"HS256","typ":"JWT"}`) + "." + b64u(`{"sub":"john.smith@acmewidgets.com","name":"John Smith","tid":"6f1d2c3b-4a5e-4f60-8b7c-9d0e1f2a3b4c"}`) + ".c2lnbmF0dXJlLXNpZw\n"),
		"events.log":  encUTF16LE.encode([]byte("2025-03-02 user jsmith logged on from 10.20.30.40 host PRDSQL01\r\n")),
		"url.txt":     []byte("https://x.example/cb?mail=john.smith%40acmewidgets.com&db=postgres://app:p%40ssw0rd9@db.acmewidgets.com/prod\n"),
		"plain.txt":   []byte("nothing sensitive: ThisIsAVeryLongCamelCaseIdentifierName da39a3ee5e6b4b0d3255bfef95601890afd80709\n"),
	}
	dir := filepath.Join(t.TempDir(), "in")
	writeTree(t, dir, files)
	return dir, files
}

func TestPipelineRoundTrip(t *testing.T) {
	ws := newTestWS(t, e2eTerms)
	in, files := e2eInput(t)
	out, back := filepath.Join(t.TempDir(), "out"), filepath.Join(t.TempDir(), "back")
	w := []string{"--workspace", ws}
	run(t, 0, append([]string{"run", in, out}, w...)...)
	run(t, 0, append([]string{"restore", out, back}, w...)...)

	for name, want := range files {
		if got := read(t, filepath.Join(back, name)); !bytes.Equal(got, want) {
			t.Errorf("%s did not come back byte for byte:\n got %q\nwant %q", name, got, want)
		}
	}
	if got := read(t, filepath.Join(out, "plain.txt")); !bytes.Equal(got, files["plain.txt"]) {
		t.Errorf("text with nothing sensitive changed: %q", got)
	}
	run(t, 0, append([]string{"verify", out}, w...)...)
	if stdout, _ := run(t, 1, append([]string{"verify", in}, w...)...); !strings.Contains(stdout, "step01.ps1") || !strings.Contains(stdout, "events.log") {
		t.Errorf("verify missed the leaks that are only inside an encoding:\n%s", stdout)
	}

	// what the encodings hold now: none of the real values, and valid encodings
	cmd := string(decodePS(t, read(t, filepath.Join(out, "step01.ps1"))))
	for _, real := range []string{"acmewidgets", "jsmith", "Sup3rS3cret!", "prdsql01"} {
		if strings.Contains(strings.ToLower(cmd), strings.ToLower(real)) {
			t.Errorf("the anonymised command still holds %q: %s", real, cmd)
		}
	}
	if !strings.Contains(cmd, "net use \\\\") || !strings.Contains(cmd, "Invoke-Command -ComputerName") {
		t.Errorf("the anonymised command lost its shape: %s", cmd)
	}
	basic := string(read(t, filepath.Join(out, "http.log")))
	tok := strings.Fields(strings.Split(basic, "\r\n")[0])[2]
	creds, err := base64.StdEncoding.DecodeString(tok)
	if err != nil || !strings.Contains(string(creds), ":") || strings.Contains(string(creds), "svc_backup") || strings.Contains(string(creds), "Backup#2024pw") {
		t.Errorf("basic credentials: %q (%v)", creds, err)
	}
	if !strings.HasSuffix(basic, "Host: portal."+strings.SplitN(strings.Split(basic, "Host: portal.")[1], "\r\n", 2)[0]+"\r\n") {
		t.Errorf("the CRLF line ends of the log were not kept: %q", basic)
	}
	u16 := read(t, filepath.Join(out, "events.log"))
	if !bytes.HasPrefix(u16, []byte{0xFF, 0xFE}) || len(u16)%2 != 0 {
		t.Errorf("the UTF-16 log lost its byte-order mark: %x", u16[:4])
	}
	if tx, _, _ := fileText(mustCore(t), u16); strings.Contains(string(tx), "jsmith") || strings.Contains(string(tx), "10.20.30.40") {
		t.Errorf("the UTF-16 log still holds real values: %q", tx)
	}
	jwt := strings.TrimPrefix(strings.TrimSpace(string(read(t, filepath.Join(out, "token.txt")))), "access_token=")
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("the token is %q", jwt)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || strings.Contains(string(payload), "acmewidgets") || strings.Contains(string(payload), "6f1d2c3b") || !strings.Contains(string(payload), `"tid":"`) {
		t.Errorf("the token payload is %q (%v)", payload, err)
	}
	if parts[2] == "c2lnbmF0dXJlLXNpZw" || len(parts[2]) != len("c2lnbmF0dXJlLXNpZw") {
		t.Errorf("the signature is %q", parts[2])
	}
}

func mustCore(t *testing.T) *Core { c, _ := testCore(t); return c }

func decodePS(t *testing.T, script []byte) []byte {
	t.Helper()
	i := bytes.Index(script, []byte("-EncodedCommand "))
	if i < 0 {
		t.Fatalf("no encoded command in %q", script)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(script[i+len("-EncodedCommand "):])))
	if err != nil {
		t.Fatal(err)
	}
	text, ok := fromUTF16LE(raw)
	if !ok {
		t.Fatal("not UTF-16")
	}
	return text
}

func TestPipelineIsIdempotent(t *testing.T) {
	ws := newTestWS(t, e2eTerms)
	in, _ := e2eInput(t)
	out := filepath.Join(t.TempDir(), "out")
	w := []string{"--workspace", ws}
	run(t, 0, append([]string{"run", in, out}, w...)...)
	vault := read(t, filepath.Join(ws, "vault.json"))
	run(t, 0, append([]string{"scan", out}, w...)...)
	run(t, 0, append([]string{"map"}, w...)...)
	if after := read(t, filepath.Join(ws, "vault.json")); !bytes.Equal(vault, after) {
		t.Error("scanning the anonymised copy found new values to map: the fakes inside the encodings are not recognised as fakes")
	}
	// anonymising the copy again changes nothing
	again := filepath.Join(t.TempDir(), "again")
	run(t, 0, append([]string{"apply", out, again}, w...)...)
	for _, name := range []string{"step01.ps1", "secret.yaml", "http.log", "token.txt", "events.log", "url.txt"} {
		if !bytes.Equal(read(t, filepath.Join(out, name)), read(t, filepath.Join(again, name))) {
			t.Errorf("%s changed when the anonymised copy was anonymised again", name)
		}
	}
}

func TestDecodingCanBeSwitchedOff(t *testing.T) {
	ws := newTestWS(t, e2eTerms)
	must(t, os.WriteFile(filepath.Join(ws, "config.json"), []byte(`{"context": null, "categories": {}, "decode": {"enabled": false}}`), 0o644))
	in, files := e2eInput(t)
	out := filepath.Join(t.TempDir(), "out")
	run(t, 0, "run", in, out, "--workspace", ws)
	if got := read(t, filepath.Join(out, "step01.ps1")); !bytes.Equal(got, files["step01.ps1"]) {
		t.Error("an encoded command was opened though decoding is off")
	}
	if _, err := os.Stat(filepath.Join(out, "events.log")); err == nil {
		t.Error("a UTF-16 file was written though decoding is off: it is binary again, and binary files are not copied")
	}
}

func TestUTF16FileKeepsItsEndiannessAndMark(t *testing.T) {
	ws := newTestWS(t, e2eTerms)
	in := filepath.Join(t.TempDir(), "in")
	line := "user jsmith on PRDSQL01 from 10.20.30.40\n"
	writeTree(t, in, map[string][]byte{
		"le.txt":   encUTF16LE.encode([]byte(line)),
		"be.txt":   encUTF16BE.encode([]byte(line)),
		"u32.txt":  encUTF32LE.encode([]byte(line)),
		"u32b.txt": encUTF32BE.encode([]byte(line)),
	})
	out, back := filepath.Join(t.TempDir(), "out"), filepath.Join(t.TempDir(), "back")
	w := []string{"--workspace", ws}
	run(t, 0, append([]string{"run", in, out}, w...)...)
	run(t, 0, append([]string{"restore", out, back}, w...)...)
	core := mustCore(t)
	for name, enc := range map[string]*fileEnc{"le.txt": encUTF16LE, "be.txt": encUTF16BE, "u32.txt": encUTF32LE, "u32b.txt": encUTF32BE} {
		got, e, ok := fileText(core, read(t, filepath.Join(out, name)))
		if !ok || e == nil || e.name != enc.name {
			t.Errorf("%s: the anonymised copy is not %s", name, enc.name)
		}
		if strings.Contains(string(got), "jsmith") || strings.Contains(string(got), "10.20.30.40") {
			t.Errorf("%s: %q", name, got)
		}
		if !bytes.Equal(read(t, filepath.Join(back, name)), enc.encode([]byte(line))) {
			t.Errorf("%s did not restore", name)
		}
	}
}

// TestRandomRoundTrip hides random mixes of real values in random encodings and
// requires that anonymising and restoring give the input back, and that nothing
// real is left in the anonymised text, however it is encoded.
func TestRandomRoundTrip(t *testing.T) {
	ws := newTestWS(t, `{"terms":[
  {"category":"person","values":["John Smith","jsmith"]},
  {"category":"hostname","values":["PRDSQL01"]}],"keep":[]}`)
	reals := []string{
		"john.smith@acmewidgets.com", "jsmith", "John Smith", "prdsql01.corp.acmewidgets.com", "10.20.30.40",
		"password=Sup3rS3cret!", "api key sk-ant-abcdefghijklmnopqrstuvwxyz0123456789", "PRDSQL01",
	}
	rng := rand.New(rand.NewSource(42))
	words := []string{"the", "server", "reported", "that", "user", "logged", "in", "from", "and", "then", "failed", "twice"}
	phrase := func() string {
		var b strings.Builder
		for i, n := 0, 3+rng.Intn(6); i < n; i++ {
			b.WriteString(words[rng.Intn(len(words))])
			b.WriteByte(' ')
			if rng.Intn(3) == 0 {
				b.WriteString(reals[rng.Intn(len(reals))])
				b.WriteByte(' ')
			}
		}
		return strings.TrimSpace(b.String())
	}
	encoders := []func(string) string{
		func(s string) string { return "echo " + b64(s) + " | base64 -d" },
		func(s string) string { return "powershell -enc " + ps64(s) },
		func(s string) string { return "blob: " + b64(b64(s)) },
		func(s string) string { return "data: " + base64.URLEncoding.EncodeToString([]byte(s)) },
		func(s string) string { return "plain: " + s },
	}
	in := filepath.Join(t.TempDir(), "in")
	files := map[string][]byte{}
	for i := 0; i < 60; i++ {
		var doc strings.Builder
		for j := 0; j < 4; j++ {
			doc.WriteString(encoders[rng.Intn(len(encoders))](phrase()))
			doc.WriteString("\n")
		}
		files[fmt.Sprintf("f%02d.txt", i)] = []byte(doc.String())
	}
	writeTree(t, in, files)
	out, back := filepath.Join(t.TempDir(), "out"), filepath.Join(t.TempDir(), "back")
	w := []string{"--workspace", ws}
	run(t, 0, append([]string{"run", in, out}, w...)...)
	run(t, 0, append([]string{"restore", out, back}, w...)...)
	for name, want := range files {
		if got := read(t, filepath.Join(back, name)); !bytes.Equal(got, want) {
			t.Fatalf("%s did not round-trip:\n got %q\nwant %q", name, got, want)
		}
	}
	run(t, 0, append([]string{"verify", out}, w...)...)
}

// TestUnpaddedBase64KeepsItsContent documents the one place where restore is not
// byte for byte: an unpadded token whose length, after a substitution, is a
// multiple of four looks the same padded or not, so restore writes it padded.
// What the token holds is restored exactly.
func TestUnpaddedBase64KeepsItsContent(t *testing.T) {
	ws := newTestWS(t, e2eTerms)
	in := filepath.Join(t.TempDir(), "in")
	var token string
	for n := 0; n < 40; n++ { // a text whose unpadded base64 has a length of 2 mod 4
		text := "contact john.smith@acmewidgets.com " + strings.Repeat("x", n)
		if tok := base64.RawStdEncoding.EncodeToString([]byte(text)); len(tok)%4 == 2 {
			token = tok
			break
		}
	}
	if token == "" {
		t.Fatal("no unpadded token with a length of 2 mod 4")
	}
	writeTree(t, in, map[string][]byte{"a.txt": []byte("data: " + token + "\n")})
	out, back := filepath.Join(t.TempDir(), "out"), filepath.Join(t.TempDir(), "back")
	w := []string{"--workspace", ws}
	run(t, 0, append([]string{"run", in, out}, w...)...)
	run(t, 0, append([]string{"restore", out, back}, w...)...)
	got := strings.TrimSpace(strings.TrimPrefix(string(read(t, filepath.Join(back, "a.txt"))), "data: "))
	want, err := base64.RawStdEncoding.DecodeString(token)
	must(t, err)
	have, err := base64.StdEncoding.DecodeString(got + strings.Repeat("=", (4-len(got)%4)%4))
	must(t, err)
	if !bytes.Equal(want, have) {
		t.Errorf("restored content %q, want %q", have, want)
	}
}

func pemBody(n int) string {
	raw := make([]byte, n)
	rand.New(rand.NewSource(int64(n))).Read(raw)
	return base64.StdEncoding.EncodeToString(raw)
}

func wrapLines(s string, w int, sep string) string {
	var out []string
	for len(s) > 0 {
		k := min(w, len(s))
		out = append(out, s[:k])
		s = s[k:]
	}
	return strings.Join(out, sep)
}

func TestPEMPrivateKeys(t *testing.T) {
	core, _ := testCore(t)
	body := pemBody(900)
	cases := map[string]string{
		"lf":        "-----BEGIN RSA PRIVATE KEY-----\n" + wrapLines(body, 64, "\n") + "\n-----END RSA PRIVATE KEY-----\n",
		"crlf":      "-----BEGIN PRIVATE KEY-----\r\n" + wrapLines(body, 76, "\r\n") + "\r\n-----END PRIVATE KEY-----\r\n",
		"openssh":   "-----BEGIN OPENSSH PRIVATE KEY-----\n" + wrapLines("b3BlbnNzaC1rZXktdjEAAAAA"+body, 70, "\n") + "\n-----END OPENSSH PRIVATE KEY-----\n",
		"escaped":   `{"private_key": "-----BEGIN PRIVATE KEY-----\n` + wrapLines(body, 64, `\n`) + `\n-----END PRIVATE KEY-----\n"}` + "\n",
		"oneline":   "-----BEGIN EC PRIVATE KEY-----\n" + body + "\n-----END EC PRIVATE KEY-----\n",
		"encrypted": "-----BEGIN ENCRYPTED PRIVATE KEY-----\n" + wrapLines(body, 64, "\n") + "\n-----END ENCRYPTED PRIVATE KEY-----\n",
	}
	for name, doc := range cases {
		regs := core.findRegions([]byte(doc))
		if len(regs) != 1 || regs[0].dec.id != "pem_private_key" {
			t.Errorf("%s: regions %v", name, regionIDs(regs))
			continue
		}
		r := regs[0]
		if name != "openssh" && string(r.text) != body {
			t.Errorf("%s: the body was not unwrapped (%d bytes)", name, len(r.text))
		}
		if back, ok := r.encode(r.text); !ok || string(back) != doc[r.start:r.end] {
			t.Errorf("%s: the body was not wrapped again as it was", name)
		}
		fake := strings.Map(func(c rune) rune {
			if c >= 'a' && c <= 'z' {
				return 'q'
			}
			return c
		}, string(r.text))
		got, ok := r.encode([]byte(fake))
		if !ok || !strings.HasPrefix(doc, string(got[:0])) || len(got) != r.end-r.start {
			t.Errorf("%s: a body of the same length did not keep the layout", name)
		}
	}
	// a public key and a certificate are not secrets
	pub := "-----BEGIN CERTIFICATE-----\n" + wrapLines(body, 64, "\n") + "\n-----END CERTIFICATE-----\n"
	for _, r := range core.findRegions([]byte(pub)) {
		if r.dec.id == "pem_private_key" {
			t.Error("a certificate was taken for a private key")
		}
	}
}

func TestPEMPipeline(t *testing.T) {
	ws := newTestWS(t, `{"terms":[],"keep":[]}`)
	body := pemBody(1200)
	files := map[string][]byte{
		"id_rsa":      []byte("-----BEGIN RSA PRIVATE KEY-----\n" + wrapLines(body, 64, "\n") + "\n-----END RSA PRIVATE KEY-----\n"),
		"sa.json":     []byte(`{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----\n` + wrapLines(body, 64, `\n`) + `\n-----END PRIVATE KEY-----\n"}` + "\n"),
		"windows.pem": []byte("-----BEGIN PRIVATE KEY-----\r\n" + wrapLines(pemBody(700), 64, "\r\n") + "\r\n-----END PRIVATE KEY-----\r\n"),
	}
	in := filepath.Join(t.TempDir(), "in")
	writeTree(t, in, files)
	out, back := filepath.Join(t.TempDir(), "out"), filepath.Join(t.TempDir(), "back")
	w := []string{"--workspace", ws}
	run(t, 0, append([]string{"run", in, out}, w...)...)
	run(t, 0, append([]string{"restore", out, back}, w...)...)
	for name, want := range files {
		got := read(t, filepath.Join(out, name))
		if strings.Contains(string(got), body[:60]) || strings.Contains(string(got), pemBody(700)[:60]) {
			t.Errorf("%s: the key body is still there", name)
		}
		head := bytes.Index(want, []byte("PRIVATE KEY-----")) + len("PRIVATE KEY-----")
		foot := bytes.LastIndex(want, []byte("-----END"))
		if len(got) != len(want) || !bytes.HasPrefix(got, want[:head]) || !bytes.HasSuffix(got, want[foot:]) {
			t.Errorf("%s: the anonymised key lost its header, footer or length (%d bytes, want %d)", name, len(got), len(want))
		}
		if bytes.Count(got, []byte("\n")) != bytes.Count(want, []byte("\n")) || bytes.Count(got, []byte("\r")) != bytes.Count(want, []byte("\r")) {
			t.Errorf("%s: the line breaks of the key changed", name)
		}
		if !bytes.Equal(read(t, filepath.Join(back, name)), want) {
			t.Errorf("%s did not restore", name)
		}
	}
	run(t, 0, append([]string{"verify", out}, w...)...)
	run(t, 0, append([]string{"scan", out}, w...)...)
	vault := read(t, filepath.Join(ws, "vault.json"))
	run(t, 0, append([]string{"map"}, w...)...)
	if !bytes.Equal(vault, read(t, filepath.Join(ws, "vault.json"))) {
		t.Error("scanning the anonymised keys found new values")
	}
}

// TestFieldDetectorsStayOnTheirLine: a command on one line must not be read with
// the options of another. slopMop applies its rules one line at a time; ta-dah
// scans whole texts, so the rules ported from it are bound to the line.
func TestFieldDetectorsStayOnTheirLine(t *testing.T) {
	ws := newTestWS(t, `{"terms":[],"keep":[]}`)
	in := filepath.Join(t.TempDir(), "in")
	writeTree(t, in, map[string][]byte{"a.sh": []byte(
		"curl -u admin:Hunter2Hunter2 https://x.example/api\n" +
			"mysql -u reporter -pTr0ub4dor3x -h db.example\n" +
			"mysql -u\nsomeone\n--other-flag -pNotAPassword9\n")})
	run(t, 0, "scan", in, "--workspace", ws)
	users := string(read(t, filepath.Join(ws, "features", "username.txt")))
	if !strings.Contains(users, "\treporter\t") {
		t.Errorf("the mysql user was lost to a match that began on the curl line:\n%s", users)
	}
	pw := string(read(t, filepath.Join(ws, "features", "password.txt")))
	if strings.Contains(pw, "NotAPassword9") || strings.Contains(users, "someone") {
		t.Errorf("a rule matched across lines:\nusers:\n%s\npasswords:\n%s", users, pw)
	}
}

// TestContextRulesNeedTheirToolOnTheLine: slopMop's rules name the tool, and a
// command is read with its own tool only. A file that mentions schtasks or mysql
// somewhere must not make `forfiles /p c:\` or `msbuild /p:Configuration=Release`
// a password.
func TestContextRulesNeedTheirToolOnTheLine(t *testing.T) {
	ws := newTestWS(t, `{"terms":[],"keep":[]}`)
	in := filepath.Join(t.TempDir(), "in")
	writeTree(t, in, map[string][]byte{
		"ci.cmd": []byte("rem we also use schtasks, mysql, curl, ldapsearch, smbclient and freerdp here\r\n" +
			"msbuild app.sln /p:Configuration=Release /p:Platform=x64\r\n" +
			"forfiles /p c:\\ /c \"cmd /c echo @file\"\r\n" +
			"othertool -u alice:notapassword12 --flag\r\n" +
			"othertool -u alice -pnotapassword12\r\n" +
			"othertool -D cn=x -w notapassword12\r\n" +
			"othertool -U alice%notapassword12\r\n"),
		"real.sh": []byte("curl -u admin:Hunter2Hunter2 https://x.example/\n" +
			"schtasks /create /tn x /ru jsmith /rp \"Sch3dP@ss\"\n" +
			"xfreerdp /u:jsmith /p:Fr33Rdp! /v:host\n" +
			"mysql -u reporter -pTr0ub4dor3x\n" +
			"ldapsearch -x -D \"cn=svc,dc=x\" -w 'Ld4pBind#77'\n" +
			"smbclient //h/s -U administrator%P@ssw0rd\n"),
	})
	run(t, 0, "scan", in, "--workspace", ws)
	pw := string(read(t, filepath.Join(ws, "features", "password.txt")))
	for _, bad := range []string{"Configuration=Release", "Platform=x64", "c:\\", "notapassword12"} {
		if strings.Contains(pw, "\t"+bad+"\t") {
			t.Errorf("%q was taken for a password:\n%s", bad, pw)
		}
	}
	for _, want := range []string{"Hunter2Hunter2", "Sch3dP@ss", "Fr33Rdp!", "Tr0ub4dor3x", "Ld4pBind#77", "P@ssw0rd"} {
		if !strings.Contains(pw, "\t"+want+"\t") {
			t.Errorf("the password %q of a real command was missed:\n%s", want, pw)
		}
	}
	if users := string(read(t, filepath.Join(ws, "features", "username.txt"))); strings.Contains(users, "alice") {
		t.Errorf("the user of an unrelated tool was taken:\n%s", users)
	}
}
