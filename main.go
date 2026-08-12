package main

import (
	"flag"
	"fmt"
	"os"
	"time"
)

func main() {
	target := flag.String("target", "", "host or host:port to inspect")
	asJSON := flag.Bool("json", false, "emit machine-readable JSON")
	insecure := flag.Bool("insecure", false, "skip certificate verification")
	timeout := flag.Duration("timeout", 10*time.Second, "dial timeout")
	flag.Parse()

	if *target == "" && flag.NArg() > 0 {
		*target = flag.Arg(0)
	}
	if *target == "" {
		fmt.Fprintln(os.Stderr, "usage: chain [-json] [-insecure] host[:port]")
		os.Exit(2)
	}

	chain, err := fetchChain(*target, *insecure, *timeout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "chain: %v\n", err)
		os.Exit(1)
	}

	if *asJSON {
		out, err := renderJSON(chain)
		if err != nil {
			fmt.Fprintf(os.Stderr, "chain: %v\n", err)
			os.Exit(1)
		}
		fmt.Print(out)
		return
	}
	fmt.Print(renderText(chain))
}
