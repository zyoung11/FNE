//go:build linux

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

// cliVersion is the version printed by the version command
const cliVersion = "0.4.6"

const (
	cliMauve = "\x1b[38;2;198;160;246m"
	cliBold  = "\x1b[1m"
)

// cliCommand pairs a command name with its help summary
type cliCommand struct {
	name    string
	summary string
}

// cliCommands lists the commands shown in the help page
var cliCommands = []cliCommand{
	{name: "help", summary: "Show help"},
	{name: "version", summary: "Show version"},
	{name: "run", summary: "Run server in foreground"},
	{name: "install", summary: "Install server service"},
	{name: "uninstall", summary: "Uninstall server service"},
}

// handleCLI dispatches Linux CLI commands and reports whether it handled the call
func handleCLI(args []string) (int, bool) {
	return dispatchCLI(args, os.Stdout, os.Stderr)
}

// dispatchCLI runs one CLI command and returns its exit code and handled state
func dispatchCLI(args []string, stdout, stderr io.Writer) (int, bool) {
	if len(args) == 0 {
		return 0, false
	}
	switch args[0] {
	case "help", "-h", "--help":
		if len(args) != 1 {
			fmt.Fprintf(stderr, "%s[-] %s%s\n", logRed, "wrong number of arguments", logReset)
			printHelp(stderr)
			return 2, true
		}
		printHelp(stdout)
		return 0, true
	case "version", "-v", "-V":
		if len(args) != 1 {
			fmt.Fprintf(stderr, "%s[-] %s%s\n", logRed, "wrong number of arguments", logReset)
			printHelp(stderr)
			return 2, true
		}
		fmt.Fprintf(stdout, "%sfne%s %s%s%s\n", logBlue, logReset, logGreen, cliVersion, logReset)
		return 0, true
	case "run":
		port, code, ok := parseServerPort(args[1:], "run", stderr)
		if !ok {
			return code, true
		}
		return runServerMode(port), true
	case "install":
		port, code, ok := parseServerPort(args[1:], "install", stderr)
		if !ok {
			return code, true
		}
		return installServer(port), true
	case "uninstall":
		if len(args) != 1 {
			fmt.Fprintf(stderr, "%s[-] %s%s\n", logRed, "wrong number of arguments", logReset)
			printHelp(stderr)
			return 2, true
		}
		return uninstallServer(), true
	default:
		fmt.Fprintf(stderr, "%s[-] %s%s\n", logRed, "unknown command: "+args[0], logReset)
		printHelp(stderr)
		return 2, true
	}
}

// printHelp writes the help page to w
func printHelp(w io.Writer) {
	fmt.Fprintf(w, "\n%s%sfne%s\n\n", cliBold, logBlue, logReset)
	fmt.Fprintf(w, "%sUSAGE:%s\n", cliBold+cliMauve, logReset)
	fmt.Fprintf(w, "  %sfne%s\n", logBlue, logReset)
	fmt.Fprintf(w, "  %sfne help%s\n", logBlue, logReset)
	fmt.Fprintf(w, "  %sfne version%s\n", logBlue, logReset)
	fmt.Fprintf(w, "  %sfne run%s\n", logBlue, logReset)
	fmt.Fprintf(w, "  %sfne install%s\n", logBlue, logReset)
	fmt.Fprintf(w, "  %sfne uninstall%s\n", logBlue, logReset)
	fmt.Fprintf(w, "\n%sCOMMANDS:%s\n", cliBold+cliMauve, logReset)
	for _, c := range cliCommands {
		fmt.Fprintf(w, "  %s%-10s%s %s\n", logGreen, c.name, logReset, c.summary)
	}
	fmt.Fprintln(w)
}

// parseServerPort parses the --port flag of a server command and reports handled errors
func parseServerPort(args []string, name string, stderr io.Writer) (int, int, bool) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: fne %s [--port %d]\n", name, serverDefaultPort)
	}
	port := fs.Int("port", serverDefaultPort, "server port")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, 0, false
		}
		return 0, 2, false
	}
	if fs.NArg() != 0 || *port < 1 || *port > 65535 {
		fmt.Fprintf(stderr, "%s[-] %s%s\n", logRed, "invalid arguments", logReset)
		fs.Usage()
		return 0, 2, false
	}
	return *port, 0, true
}
