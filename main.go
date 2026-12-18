package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

var rulePatterns = map[string]string{
	"password":      "password|passwd",
	"token":         "token",
	"secret":        "secret",
	"api-key":       "api[_-]?key",
	"authorization": "authorization",
	"cookie":        "cookie|set-cookie",
	"client-secret": "client[_-]?secret",
	"private-key":   "private[_-]?key|ssh[_-]?key",
}

func compileRules(rules string) (*regexp.Regexp, error) {
	parts := make([]string, 0)
	for _, name := range strings.Split(rules, ",") {
		pattern, ok := rulePatterns[strings.TrimSpace(name)]
		if !ok {
			return nil, fmt.Errorf("unknown rule %q", strings.TrimSpace(name))
		}
		parts = append(parts, pattern)
	}
	return regexp.Compile(`(?i)(` + strings.Join(parts, "|") + `)(\s*[:=]\s*)[^\s,;]+`)
}

var secretPattern, _ = compileRules("password,token,secret,api-key,authorization")

func redact(line string) string {
	return redactWith(line, secretPattern)
}

func redactWith(line string, pattern *regexp.Regexp) string {
	return pattern.ReplaceAllString(line, `${1}${2}[REDACTED]`)
}

func redactReader(input io.Reader, pattern *regexp.Regexp) ([]string, error) {
	scanner := bufio.NewScanner(input)
	// Log lines can contain serialized requests or stack traces larger than 64 KiB.
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	lines := make([]string, 0)
	for scanner.Scan() {
		lines = append(lines, redactWith(scanner.Text(), pattern))
	}
	return lines, scanner.Err()
}

func main() {
	jsonOutput := flag.Bool("json", false, "write a JSON array")
	rules := flag.String("rules", "password,token,secret,api-key,authorization", "comma-separated rules")
	flag.Parse()
	pattern, err := compileRules(*rules)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	var input io.Reader = os.Stdin
	var file *os.File
	if flag.NArg() > 1 {
		fmt.Fprintln(os.Stderr, "usage: logredactor [-json] [LOGFILE]")
		os.Exit(2)
	}
	if flag.NArg() == 1 {
		var err error
		file, err = os.Open(flag.Arg(0))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		defer file.Close()
		input = file
	}

	lines, err := redactReader(input, pattern)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *jsonOutput {
		if err := json.NewEncoder(os.Stdout).Encode(lines); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	for _, line := range lines {
		fmt.Println(line)
	}
}
