// Command tide is the analytics service. One binary runs the server or one operator command,
// picked by the first argument.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/lsariol/blackboxlog"
	"golang.org/x/term"

	"github.com/lsariol/tide/internal/api"
	"github.com/lsariol/tide/internal/config"
	"github.com/lsariol/tide/internal/domain"
	"github.com/lsariol/tide/internal/maintenance"
	"github.com/lsariol/tide/internal/source/cloudflare"
)

// command is one entry of the command table; help comes from it.
type command struct {
	name, summary, usage string
	flags                []string
	examples             []string
	run                  func(args []string) int
}

var commands []command

func init() {
	commands = []command{
		{"serve", "Run the service: the API, the source workers and storage checks", "tide serve", nil,
			[]string{"tide serve"}, runServe},
		{"health", "Exit 0 once the server in this container has become ready, then while it answers", "tide health", nil,
			[]string{"docker exec tide /tide health"}, runHealth},
		{"rebuild", "Derive events, visitors and sessions again from stored observations", "tide rebuild [--apply] [--yes]",
			[]string{"--apply  Commit the rebuild; without it the rebuild is a dry run that only reports", "--yes    Don't ask before applying"},
			[]string{"docker exec -it tide /tide rebuild", "docker exec -it tide /tide rebuild --apply"}, runRebuild},
		{"forget", "Delete one address's data and keep it from coming back", "tide forget (--ip <address> | --visitor <id>) [--apply] [--yes]",
			[]string{"--ip       The client address to delete", "--visitor  A visitor ID, whose address is deleted", "--apply    Delete; without it this is a dry run", "--yes      Don't ask before deleting"},
			[]string{"docker exec -it tide /tide forget --visitor 3f2a…", "docker exec -it tide /tide forget --ip 192.0.2.10 --apply"}, runForget},
		{"probe", "Check, read-only, what the Cloudflare tokens can read", "tide probe", nil,
			[]string{"docker exec -it tide /tide probe"}, runProbe},
		{"version", "Print the version", "tide version", nil, []string{"tide version"}, runVersion},
		{"help", "Show commands, or one command's usage", "tide help [command]", nil, []string{"tide help rebuild"}, runHelp},
	}
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		os.Exit(runHelp(nil))
	}
	for _, c := range commands {
		if c.name == args[0] {
			os.Exit(c.run(args[1:]))
		}
	}
	fmt.Fprintf(os.Stderr, "✗ Unknown command %q. Run \"tide help\" to list the commands.\n", args[0])
	os.Exit(1)
}

func runHelp(args []string) int {
	if len(args) > 0 {
		for _, c := range commands {
			if c.name == args[0] {
				fmt.Printf("%s\n\nUsage:\n  %s\n", c.summary, c.usage)
				if len(c.flags) > 0 {
					fmt.Print("\nFlags:\n")
					for _, f := range c.flags {
						fmt.Printf("  %s\n", f)
					}
				}
				fmt.Print("\nExamples:\n")
				for _, e := range c.examples {
					fmt.Printf("  %s\n", e)
				}
				return 0
			}
		}
		fmt.Fprintf(os.Stderr, "✗ Unknown command %q.\nUsage: tide help [command]\n", args[0])
		return 1
	}
	fmt.Print("Usage: tide <command>\n\nRunning:\n")
	for _, c := range commands[:2] {
		fmt.Printf("  %-8s %s\n", c.name, c.summary)
	}
	fmt.Print("\nMaintenance:\n")
	for _, c := range commands[2:5] {
		fmt.Printf("  %-8s %s\n", c.name, c.summary)
	}
	fmt.Print("\nOther:\n")
	for _, c := range commands[5:] {
		fmt.Printf("  %-8s %s\n", c.name, c.summary)
	}
	return 0
}

func runVersion(args []string) int {
	v := os.Getenv(config.KeyVersion)
	if v == "" {
		v = "dev"
	}
	fmt.Println(v)
	return 0
}

// runHealth asks the server in this container; the compose healthcheck runs it.
func runHealth(args []string) int {
	addr := os.Getenv(config.KeyAddr)
	if addr == "" {
		addr = ":4040"
	}
	_, port, _ := strings.Cut(addr, ":")
	if err := checkHealth("http://127.0.0.1:" + port); err != nil {
		fmt.Fprintf(os.Stderr, "✗ health: %v\n", err)
		return 1
	}
	return 0
}

// checkHealth passes once Tide has been ready, then while its server answers: start-up readiness gates
// a deploy, and a later database outage shows in /readyz without failing the container.
func checkHealth(base string) error {
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(base + "/readyz")
	if err != nil {
		return fmt.Errorf("the server isn't answering: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	var r api.Readiness
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&r); err != nil {
		return fmt.Errorf("the server answered %s", resp.Status)
	}
	if r.Reason == api.ReasonStarting {
		return errors.New("not ready yet: migrations or the database connection haven't finished; see the container's log")
	}
	return nil
}

// setup reads the environment and settings for a maintenance command.
func setup() (config.Env, config.File, bool) {
	env, err := config.LoadEnv(os.Getenv, true)
	if err != nil {
		fmt.Fprintf(os.Stderr, "✗ %v\n", err)
		return env, config.File{}, false
	}
	cfg, err := config.Load(env.ConfigPath, env.ConfigExplicit)
	if err != nil {
		fmt.Fprintf(os.Stderr, "✗ %v\n", err)
		return env, cfg, false
	}
	return env, cfg, true
}

// confirm asks (y/N); without a terminal it refuses, naming --yes.
func confirm(env config.Env, verb, question string) bool {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprintf(os.Stderr, "✗ %s cancelled: no answer to the confirmation. Use --yes to %s without asking.\n", strings.ToUpper(verb[:1])+verb[1:], verb)
		return false
	}
	envName := env.AppEnv
	if envName == "prod" && term.IsTerminal(int(os.Stderr.Fd())) && os.Getenv("NO_COLOR") == "" {
		envName = "\x1b[31mprod\x1b[0m"
	}
	fmt.Fprintf(os.Stderr, "? [%s] %s (y/N) ", envName, question)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.EqualFold(strings.TrimSpace(line), "y") || strings.EqualFold(strings.TrimSpace(line), "yes")
}

// printReport writes a report's fields as aligned Key: value lines.
func printReport(v any) {
	b, _ := json.Marshal(v)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	keys := make([]string, 0, len(m))
	width := 0
	for k := range m {
		keys = append(keys, k)
		width = max(width, len(k))
	}
	sort.Strings(keys)
	for _, k := range keys {
		label := strings.ToUpper(k[:1]) + strings.ReplaceAll(k[1:], "_", " ") + ":"
		fmt.Printf("%-*s  %v\n", width+2, label, m[k])
	}
}

func runRebuild(args []string) int {
	fs := flag.NewFlagSet("rebuild", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	apply := fs.Bool("apply", false, "")
	yes := fs.Bool("yes", false, "")
	fs.BoolVar(yes, "y", false, "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "✗ Usage: tide rebuild [--apply] [--yes]")
		return 1
	}
	env, cfg, ok := setup()
	if !ok {
		return 1
	}
	if *apply && !*yes && !confirm(env, "rebuild", "Replace every event, visitor and session with ones derived again from stored observations?") {
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, err := openStore(ctx, env)
	if err != nil {
		fmt.Fprintf(os.Stderr, "✗ %v\n", err)
		return 1
	}
	defer st.Close()
	fmt.Fprintln(os.Stderr, "! Ingestion waits while this runs.")
	r, err := maintenance.Rebuild(ctx, st, newProcessor(&cfg, env), *apply)
	if err != nil {
		fmt.Fprintf(os.Stderr, "✗ rebuild: %v\n", err)
		return 1
	}
	printReport(r)
	if *apply {
		fmt.Fprintln(os.Stderr, "✓ Rebuilt. Session IDs whose first event changed are new; old links to them answer 404.")
	} else {
		fmt.Fprintln(os.Stderr, "✓ Dry run: nothing changed. Run again with --apply to commit.")
	}
	return 0
}

func runForget(args []string) int {
	fs := flag.NewFlagSet("forget", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	ipText := fs.String("ip", "", "")
	visitor := fs.String("visitor", "", "")
	apply := fs.Bool("apply", false, "")
	yes := fs.Bool("yes", false, "")
	fs.BoolVar(yes, "y", false, "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || (*ipText == "") == (*visitor == "") {
		fmt.Fprintln(os.Stderr, "✗ Usage: tide forget (--ip <address> | --visitor <id>) [--apply] [--yes]")
		return 1
	}
	env, cfg, ok := setup()
	if !ok {
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, err := openStore(ctx, env)
	if err != nil {
		fmt.Fprintf(os.Stderr, "✗ %v\n", err)
		return 1
	}
	defer st.Close()
	addr, ok := domain.ParseIP(*ipText)
	if *visitor != "" {
		var text string
		if err := st.Write.QueryRow(ctx, `SELECT host(ip) FROM tide.visitor_ips WHERE visitor_id = $1 LIMIT 1`, *visitor).Scan(&text); err != nil {
			fmt.Fprintln(os.Stderr, "✗ No visitor has that ID. Copy it from the visitor's page in full.")
			return 1
		}
		addr, ok = domain.ParseIP(text)
	}
	if !ok {
		fmt.Fprintln(os.Stderr, "✗ --ip must be an IPv4 or IPv6 address.")
		return 1
	}
	if *apply && !*yes && !confirm(env, "delete", "Delete every observation, event and visitor of this address, for good?") {
		return 1
	}
	r, err := maintenance.Forget(ctx, st, newProcessor(&cfg, env), env.VisitorKey, addr, *apply)
	if err != nil {
		fmt.Fprintf(os.Stderr, "✗ forget: %v\n", err)
		return 1
	}
	printReport(r)
	if *apply {
		fmt.Fprintln(os.Stderr, "✓ Deleted, and suppressed so replays don't bring it back. Blackbox still has its own lines for up to 30 days.")
	} else {
		fmt.Fprintln(os.Stderr, "✓ Dry run: nothing changed. Run again with --apply to delete.")
	}
	return 0
}

func runProbe(args []string) int {
	if len(args) > 0 {
		fmt.Fprintln(os.Stderr, "✗ probe takes no arguments.\nUsage: tide probe")
		return 1
	}
	env, err := config.LoadEnv(os.Getenv, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "✗ %v\n", err)
		return 1
	}
	cfg, err := config.Load(env.ConfigPath, env.ConfigExplicit)
	if err != nil {
		fmt.Fprintf(os.Stderr, "✗ %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	now := time.Now().UTC()
	var findings []cloudflare.Finding
	switch {
	case env.CloudflareAccessToken == "":
		findings = append(findings, cloudflare.Finding{Check: "access", Detail: config.KeyCFAccessToken + " isn't set"})
	case cfg.Cloudflare.AccountID == "":
		findings = append(findings, cloudflare.Finding{Check: "access", Detail: "cloudflare.account_id isn't in the settings file"})
	default:
		findings = append(findings, cloudflare.ProbeAccess(ctx, cloudflare.New(cfg.Cloudflare.APIBase, env.CloudflareAccessToken), cfg.Cloudflare.AccountID, now)...)
	}
	switch {
	case env.CloudflareAnalyticsToken == "":
		findings = append(findings, cloudflare.Finding{Check: "security", Detail: config.KeyCFAnalyticToken + " isn't set"})
	case len(cfg.Cloudflare.Security.Zones) == 0:
		findings = append(findings, cloudflare.Finding{Check: "security", Detail: "no zones under cloudflare.security.zones"})
	default:
		api := cloudflare.New(cfg.Cloudflare.APIBase, env.CloudflareAnalyticsToken)
		for _, z := range cfg.Cloudflare.Security.Zones {
			findings = append(findings, cloudflare.ProbeSecurity(ctx, api, z.Tag, now)...)
		}
	}
	findings = append(findings, cloudflare.Finding{Check: "logpush", Detail: "not probed: Tide has no receiver, and creating a job would be billed usage"})
	failed := false
	for _, f := range findings {
		mark := "✗"
		if f.OK {
			mark = "✓"
		} else {
			failed = true
		}
		fmt.Printf("%s %s: %s\n", mark, f.Check, f.Detail)
	}
	fmt.Printf("%d checks\n", len(findings))
	if failed {
		return 1
	}
	return 0
}

// logger is the service logger; out names where it writes.
func logger(out io.Writer) *slog.Logger {
	return blackboxlog.New(blackboxlog.Options{Output: out})
}
