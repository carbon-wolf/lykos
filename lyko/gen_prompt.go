package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/term"
)

// genInteractive walks the user through creating a per-node lykod runtime config.
func genInteractive(o *options) (cancelled bool, err error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return false, nil
	}
	rd := bufio.NewReader(os.Stdin)
	ask := func(label, def string) (string, bool) {
		fmt.Printf("  %-24s[%s]: ", label, def)
		line, rerr := rd.ReadString('\n')
		if rerr != nil {
			return "", true
		}
		line = strings.TrimSpace(line)
		if strings.EqualFold(line, "q") || strings.EqualFold(line, "quit") || strings.EqualFold(line, "exit") {
			return "", true
		}
		if line == "" {
			return def, false
		}
		return line, false
	}

	fmt.Println("lyko generate — interactive lykod config wizard (Enter for default, q to cancel)")
	label := fmt.Sprintf("node-%d", time.Now().Unix())
	v, cancel := ask("1. Key label (for revoke)", label)
	if cancel {
		return true, nil
	}
	label = v

	v, cancel = ask("2. Default node ID", label)
	if cancel {
		return true, nil
	}
	id := v

	urlDef := strings.Join(o.urls, ",")
	v, cancel = ask("3. Hub WSS URL(s)", urlDef)
	if cancel {
		return true, nil
	}
	urls := splitCSV(v)
	if len(urls) == 0 {
		urls = o.urls
	}

	ipDef := strings.Join(o.ips, ",")
	v, cancel = ask("4. Direct IP(s) (optional)", ipDef)
	if cancel {
		return true, nil
	}
	ips := splitCSV(v)

	outDef := "lykod-" + label + ".json"
	v, cancel = ask("5. Output config path", outDef)
	if cancel {
		return true, nil
	}
	out := v
	if out == "" {
		out = outDef
	}

	fmt.Println("\nSummary:")
	fmt.Printf("  label=%s  id=%s  urls=%s  ips=%s\n", label, id, strings.Join(urls, ","), strings.Join(ips, ","))
	fmt.Printf("  output=%s\n", out)
	v, cancel = ask("Register key & write config? (Y/n)", "Y")
	if cancel || strings.EqualFold(v, "n") || strings.EqualFold(v, "no") {
		return true, nil
	}

	o.label = label
	o.agent = id
	o.urls = urls
	o.ips = ips
	o.out = out
	o.configSet = true
	return false, nil
}
