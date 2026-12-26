package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/ledger"
	"github.com/vikramwish/deadbolt/internal/proxy"
	"github.com/vikramwish/deadbolt/internal/sandbox"
)

func cmdSandbox(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sandbox", flag.ContinueOnError)
	fs.SetOutput(stderr)
	backend := fs.String("backend", "auto", "sandbox backend: auto, seatbelt, bwrap, docker, podman, or vm")
	repoFlag := fs.String("repo", "", "repository directory")
	allowNet := fs.Bool("allow-network", false, "allow unrestricted outbound network inside sandbox")
	proxyAllow := fs.String("proxy-allow", "", "comma-separated egress host allowlist routed through loopback audit proxy (Seatbelt enforces proxy-only TCP)")
	image := fs.String("image", "alpine:3.21", "container image for docker/podman backend")
	memMB := fs.Int("memory-mb", 2048, "memory limit in MB (container/vm)")
	pids := fs.Int("pids-limit", 256, "PID limit (container)")
	dryRun := fs.Bool("dry-run", false, "print generated SBPL/argv/VM spec without executing")
	asJSON := fs.Bool("json", false, "JSON output for --dry-run")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(stderr, "usage: deadbolt sandbox [--backend auto|seatbelt|bwrap|docker|podman|vm] [--repo DIR] [--allow-network|--proxy-allow hosts] [--dry-run] [--json] -- <cmd> [args...]")
		return 1
	}

	repo := *repoFlag
	if repo == "" {
		var err error
		repo, err = os.Getwd()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	absRepo, err := filepath.Abs(repo)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	home, _ := config.ResolveHome()
	userHome, _ := os.UserHomeDir()

	var px *proxy.Proxy
	var proxyAddr string
	var extraEnv []string
	if strings.TrimSpace(*proxyAllow) != "" && !*dryRun {
		var hosts []string
		for _, h := range strings.Split(*proxyAllow, ",") {
			if h = strings.TrimSpace(h); h != "" {
				hosts = append(hosts, h)
			}
		}
		var perr error
		px, perr = proxy.New(proxy.Options{
			AllowHosts: hosts,
			OnEvent: func(ev proxy.Event) {
				fmt.Fprintf(stderr, "[deadbolt-proxy] %s %s %s up=%dB down=%dB (%s)\n", ev.Decision, ev.Method, ev.Host, ev.BytesUp, ev.BytesDown, ev.Reason)
			},
		})
		if perr != nil {
			fmt.Fprintln(stderr, perr)
			return 1
		}
		defer px.Close()
		proxyAddr = px.Addr()
		u := px.URL()
		extraEnv = []string{
			"HTTP_PROXY=" + u,
			"HTTPS_PROXY=" + u,
			"ALL_PROXY=" + u,
			"http_proxy=" + u,
			"https_proxy=" + u,
			"all_proxy=" + u,
		}
	}

	plan, err := sandbox.BuildPlan(sandbox.Options{
		Backend:      *backend,
		RepoRoot:     absRepo,
		DeadboltHome: home,
		HomeDir:      userHome,
		AllowNetwork: *allowNet,
		ProxyAddr:    proxyAddr,
		Image:        *image,
		MemoryMB:     *memMB,
		PIDsLimit:    *pids,
		Command:      cmdArgs,
		DryRun:       *dryRun,
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	if *dryRun {
		if *asJSON {
			_ = json.NewEncoder(stdout).Encode(plan)
			return 0
		}
		fmt.Fprintf(stdout, "Backend: %s (available=%v, allow_network=%v)\n", plan.Backend, plan.Available, plan.AllowNetwork)
		if plan.Profile != "" {
			fmt.Fprintf(stdout, "--- Profile / Spec ---\n%s\n", strings.TrimSpace(plan.Profile))
		}
		if plan.Executable != "" {
			fmt.Fprintf(stdout, "--- Command ---\n%s %s\n", plan.Executable, strings.Join(plan.Args, " "))
		}
		for _, w := range plan.Warnings {
			fmt.Fprintf(stdout, "NOTE: %s\n", w)
		}
		return 0
	}

	code, rerr := sandbox.RunWithEnv(plan, extraEnv)
	if rerr != nil {
		fmt.Fprintln(stderr, rerr)
		return 1
	}
	// Best-effort audit record if this repo already has Deadbolt initialized.
	if _, serr := os.Stat(filepath.Join(absRepo, config.PolicyFile)); serr == nil {
		if ctx, oerr := openContext(absRepo); oerr == nil {
			dec := ledger.DecisionInfo
			if code != 0 {
				dec = ledger.DecisionAllow
			}
			_, _ = ctx.ledger.Append(ledger.Input{
				EventType: ledger.EventDecision,
				Decision:  dec,
				Tool:      "SANDBOX:" + plan.Backend,
				Summary:   fmt.Sprintf("Executed sandboxed command (exit=%d, net=%v)", code, plan.AllowNetwork),
				Target:    strings.Join(cmdArgs, " "),
			})
		}
	}
	return code
}
