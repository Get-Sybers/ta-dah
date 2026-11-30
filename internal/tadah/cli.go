package tadah

// CLI contract (SPEC §10), init (SPEC §2) and mint (SPEC §9).

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

// Version is the version reported by `tadah version` and mint's User-Agent.
const Version = "0.1.0"

const apiGenerate = "/d3aece8093b71007b5ccfedad91ebb11/generate"

const usageText = `usage: tadah <command> [options]

commands:
  init                                  create the workspace (key, vault, terms, canaries)
  scan INPUT [--bulk-extractor] [--from-bulk-extractor DIR] [--slopmop] [--from-slopmop DIR]
                                        find sensitive values -> workspace/features/*.txt
  map                                   map features to the fake business + canaries -> vault
  apply INPUT OUTPUT                    write an anonymised copy of INPUT to OUTPUT
  run INPUT OUTPUT [--bulk-extractor] [--slopmop]
                                        scan + map + apply
  restore INPUT OUTPUT                  reverse the mapping (e.g. on AI-generated output)
  verify PATH [--show]                  check PATH for any real value that leaked through
  mint --kind KIND [--count N] (--email E | --webhook URL) [--memo M] [--server URL]
                                        create canarytokens and add them to the pool

global options: --workspace DIR (default .tadah, or $TADAH_WORKSPACE)
                --core DIR      use rules from DIR instead of the ones built in (or $TADAH_CORE)
`

var valueOpts = map[string]bool{
	"--workspace": true, "--core": true, "--from-bulk-extractor": true, "--from-slopmop": true, "--kind": true, "--count": true,
	"--email": true, "--webhook": true, "--memo": true, "--server": true,
}

var flagOpts = map[string]bool{"--bulk-extractor": true, "--slopmop": true, "--show": true}

// parseArgs: options may appear anywhere; the first positional argument is
// the command. help is true for no arguments, -h/--help or "help".
func parseArgs(argv []string) (cmd string, opts map[string]string, pos []string, help bool) {
	if len(argv) == 0 || argv[0] == "help" {
		return "", nil, nil, true
	}
	for _, a := range argv {
		if a == "-h" || a == "--help" {
			return "", nil, nil, true
		}
	}
	opts = map[string]string{}
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if !strings.HasPrefix(a, "--") {
			pos = append(pos, a)
			continue
		}
		name, val, eq := strings.Cut(a, "=")
		switch {
		case flagOpts[name] && !eq:
			opts[name] = "1"
		case valueOpts[name]:
			if !eq {
				i++
				if i >= len(argv) {
					panic(usagef("%s needs a value", name))
				}
				val = argv[i]
			}
			opts[name] = val
		default:
			panic(usagef("unknown option %s", a))
		}
	}
	if len(pos) == 0 {
		panic(usagef("no command given"))
	}
	return pos[0], opts, pos[1:], false
}

// Run executes the tadah CLI with args (without the program name), writing
// results to stdout and progress/errors to stderr. It returns the exit
// status: 0 success, 1 error or leak found, 2 usage error. It never exits
// the process.
func Run(args []string, stdout, stderr io.Writer) (code int) {
	defer func() {
		if r := recover(); r != nil {
			switch e := r.(type) {
			case usageError:
				fmt.Fprintf(stderr, "tadah: %s\n\n%s", e.msg, usageText)
				code = 2
			case tadahError:
				fmt.Fprintf(stderr, "tadah: error: %s\n", e.msg)
				code = 1
			default:
				fmt.Fprintf(stderr, "tadah: internal error: %v\n%s", r, debug.Stack())
				code = 1
			}
		}
	}()
	cmd, opts, pos, help := parseArgs(args)
	if help {
		io.WriteString(stdout, usageText)
		return 0
	}
	if cmd == "version" {
		fmt.Fprintf(stdout, "tadah %s\n", Version)
		return 0
	}
	wsPath := opts["--workspace"]
	if wsPath == "" {
		wsPath = os.Getenv("TADAH_WORKSPACE")
	}
	if wsPath == "" {
		wsPath = ".tadah"
	}
	ws := newWorkspace(wsPath, stdout, stderr)
	need := func(n int) {
		if len(pos) != n {
			panic(usagef("%s takes %d positional argument(s)", cmd, n))
		}
	}
	switch cmd {
	case "init":
		need(0)
		cmdInit(ws)
		return 0
	case "mint":
		need(0)
		kind, ok := opts["--kind"]
		if !ok {
			panic(usagef("mint needs --kind"))
		}
		count := 1
		if c, ok := opts["--count"]; ok {
			n, err := strconv.Atoi(strings.TrimSpace(c))
			if err != nil {
				panic(usagef("--count needs an integer, not %q", c))
			}
			count = n
		}
		cmdMint(ws, kind, count, opts["--email"], opts["--webhook"], opts["--memo"], opts["--server"])
		return 0
	}
	core := loadCore(findCore(opts["--core"]), ws)
	bulk := opts["--bulk-extractor"] != ""
	switch cmd {
	case "scan":
		if len(pos) > 1 {
			panic(usagef("scan takes at most one INPUT"))
		}
		input := ""
		if len(pos) == 1 {
			input = pos[0]
		}
		cmdScan(core, ws, input, bulk, opts["--from-bulk-extractor"], opts["--slopmop"] != "", opts["--from-slopmop"])
	case "map":
		need(0)
		cmdMap(core, ws)
	case "apply":
		need(2)
		transformTree(core, ws, pos[0], pos[1], false)
	case "restore":
		need(2)
		transformTree(core, ws, pos[0], pos[1], true)
	case "run":
		need(2)
		cmdScan(core, ws, pos[0], bulk, opts["--from-bulk-extractor"], opts["--slopmop"] != "", opts["--from-slopmop"])
		cmdMap(core, newWorkspace(ws.path, stdout, stderr))
		transformTree(core, newWorkspace(ws.path, stdout, stderr), pos[0], pos[1], false)
	case "verify":
		need(1)
		return cmdVerify(core, ws, pos[0], opts["--show"] != "")
	default:
		panic(usagef("unknown command %s", cmd))
	}
	return 0
}

// ---------------------------------------------------------------------------
// init

func cmdInit(ws *Workspace) {
	for _, d := range []string{ws.path, ws.p("features")} {
		if err := os.MkdirAll(d, 0o777); err != nil {
			panic(errorf("%v", err))
		}
	}
	var kb [32]byte
	if _, err := rand.Read(kb[:]); err != nil {
		panic(errorf("cannot generate a key: %v", err))
	}
	files := []struct{ name, content string }{
		{".gitignore", "*\n"},
		{"key", hex.EncodeToString(kb[:]) + "\n"},
		{"config.json", "{\n  \"context\": null,\n  \"categories\": {}\n}\n"},
		{"terms.json", "{\n  \"terms\": [],\n  \"keep\": []\n}\n"},
		{"canaries.json", "{\n  \"version\": 1,\n  \"tokens\": []\n}\n"},
		{"vault.json", "{\n  \"version\": 1,\n  \"entities\": [],\n  \"substitutions\": []\n}\n"},
	}
	for _, f := range files {
		p := ws.p(f.name)
		if exists(p) {
			continue
		}
		mode := os.FileMode(0o666)
		if f.name == "key" {
			mode = 0o600
		}
		fh, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			panic(errorf("%v", err))
		}
		_, werr := fh.WriteString(f.content)
		cerr := fh.Close()
		if werr != nil || cerr != nil {
			panic(errorf("cannot write %s", p))
		}
		if f.name == "key" {
			_ = os.Chmod(p, 0o600) // best effort: Windows has no POSIX modes
		}
	}
	ws.warn("workspace ready at %s (keep it private: it holds the real values)", ws.path)
}

// ---------------------------------------------------------------------------
// mint

type mintRequest struct {
	TokenType string `json:"token_type"`
	Memo      string `json:"memo"`
	Email     string `json:"email,omitempty"`
	Webhook   string `json:"webhook_url,omitempty"`
}

type mintToken struct {
	ID        string   `json:"id"`
	Kind      string   `json:"kind"`
	Memo      string   `json:"memo"`
	Created   string   `json:"created"`
	Server    string   `json:"server"`
	AuthToken string   `json:"auth_token"`
	ManageURL string   `json:"manage_url"`
	Values    *ordered `json:"values"`
}

// noError mirrors `error not in (None, "", 0)`.
func noError(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case bool:
		return !x
	case json.Number:
		f, err := x.Float64()
		return err == nil && f == 0
	}
	return false
}

func loadPool(ws *Workspace) *ordered {
	p := ws.p("canaries.json")
	if !exists(p) {
		o := newOrdered()
		o.set("version", json.RawMessage("1"))
		o.set("tokens", json.RawMessage("[]"))
		return o
	}
	o, err := parseOrdered(readBytes(p))
	if err != nil {
		panic(errorf("invalid JSON in %s: %v", p, err))
	}
	if _, ok := o.vals["tokens"]; !ok {
		o.set("tokens", json.RawMessage("[]"))
	}
	return o
}

func cmdMint(ws *Workspace, kind string, count int, email, webhook, memo, server string) {
	ws.require()
	switch kind {
	case "aws_keys", "dns", "web", "smtp":
	default:
		panic(errorf("unsupported canary kind '%s' (aws_keys, dns, web, smtp)", kind))
	}
	if (email != "") == (webhook != "") {
		panic(usagef("mint needs exactly one of --email or --webhook"))
	}
	if server == "" {
		server = "https://canarytokens.org"
	}
	server = strings.TrimRight(server, "/")
	if memo == "" {
		memo = fmt.Sprintf("ta-dah canary (%s)", kind)
	}
	pool := loadPool(ws)
	var tokens []json.RawMessage
	if err := json.Unmarshal(pool.vals["tokens"], &tokens); err != nil {
		panic(errorf("canaries.json tokens must be a list: %v", err))
	}
	client := &http.Client{Timeout: 60 * time.Second} // honours HTTP(S)_PROXY / NO_PROXY
	for n := 0; n < count; n++ {
		body := compactJSON(mintRequest{TokenType: kind, Memo: memo, Email: email, Webhook: webhook})
		req, err := http.NewRequest("POST", server+apiGenerate, bytes.NewReader(body))
		if err != nil {
			panic(errorf("canarytokens request failed: %v", err))
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "ta-dah/"+Version)
		resp, err := client.Do(req)
		if err != nil {
			panic(errorf("canarytokens request failed: %v", err))
		}
		raw, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			if len(raw) > 300 {
				raw = raw[:300]
			}
			panic(errorf("canarytokens returned HTTP %d: %s", resp.StatusCode, bytes.ToValidUTF8(raw, []byte("�"))))
		}
		if err != nil {
			panic(errorf("canarytokens request failed: %v", err))
		}
		var r map[string]any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&r); err != nil || r == nil {
			panic(errorf("canarytokens request failed: invalid JSON response"))
		}
		if !noError(r["error"]) {
			msg, _ := r["error_message"].(string)
			panic(errorf("canarytokens error: %v %s", r["error"], msg))
		}
		token, _ := r["token"].(string)
		if token == "" {
			panic(errorf("canarytokens response has no token"))
		}
		auth, _ := r["auth_token"].(string)
		field := func(k string) json.RawMessage {
			v, ok := r[k]
			if !ok {
				panic(errorf("canarytokens response has no %s", k))
			}
			return compactJSON(v)
		}
		values := newOrdered()
		switch kind {
		case "aws_keys":
			values.set("aws_access_key_id", field("aws_access_key_id"))
			values.set("aws_secret_access_key", field("aws_secret_access_key"))
			if _, ok := r["region"]; ok {
				values.set("region", field("region"))
			} else {
				values.set("region", json.RawMessage(`""`))
			}
		case "dns":
			values.set("hostname", field("hostname"))
		case "web":
			values.set("token_url", field("token_url"))
		default:
			if truthy(r["unique_email"]) {
				values.set("unique_email", field("unique_email"))
			} else {
				host, ok := r["hostname"].(string)
				if !ok {
					panic(errorf("canarytokens response has no hostname"))
				}
				labels := strings.Split(host, ".")
				labels = labels[max(0, len(labels)-2):]
				values.set("unique_email", compactJSON(token+"@"+strings.Join(labels, ".")))
			}
		}
		tokens = append(tokens, compactJSON(mintToken{
			ID: token, Kind: kind, Memo: memo,
			Created:   time.Now().UTC().Format("2006-01-02T15:04:05Z"),
			Server:    server,
			AuthToken: auth,
			ManageURL: fmt.Sprintf("%s/nest/manage/%s/%s", server, auth, token),
			Values:    values,
		}))
		if tokens == nil {
			tokens = []json.RawMessage{}
		}
		pool.set("tokens", compactJSON(tokens))
		writeJSON(ws.p("canaries.json"), pool)
		ws.warn("minted %s canary %s", kind, token)
	}
}
