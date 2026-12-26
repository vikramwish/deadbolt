package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/vikramwish/deadbolt/internal/ledger"
	"github.com/vikramwish/deadbolt/internal/proxy"
)

func cmdProxy(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository directory for ledger logging (optional)")
	allowCSV := fs.String("allow-host", "", "comma-separated host allowlist (exact or *.suffix; empty denies all)")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	var allow []string
	for _, h := range strings.Split(*allowCSV, ",") {
		if h = strings.TrimSpace(h); h != "" {
			allow = append(allow, h)
		}
	}

	var ctx *context
	if *repoFlag != "" {
		var err error
		ctx, err = openContext(*repoFlag)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	px, err := proxy.New(proxy.Options{
		AllowHosts: allow,
		OnEvent: func(ev proxy.Event) {
			fmt.Fprintf(stdout, "%s %s %s up=%dB down=%dB (%s)\n", ev.Decision, ev.Method, ev.Host, ev.BytesUp, ev.BytesDown, ev.Reason)
			if ctx != nil {
				_, _ = ctx.ledger.Append(ledger.Input{
					EventType: ledger.EventDecision,
					Decision:  ev.Decision,
					Tool:      "PROXY",
					RuleID:    "egress." + strings.ToLower(ev.Decision),
					Summary:   fmt.Sprintf("%s %s (up=%dB down=%dB): %s", ev.Method, ev.Host, ev.BytesUp, ev.BytesDown, ev.Reason),
					Target:    ev.Host,
				})
			}
		},
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer px.Close()

	fmt.Fprintf(stdout, "Deadbolt egress audit proxy listening on %s (allow=%v)\n", px.URL(), allow)
	fmt.Fprintln(stdout, "NOTE: HTTPS CONNECT logs host/port/bytes only (no TLS MITM; remote closed-source servers stay opaque).")
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	return 0
}
