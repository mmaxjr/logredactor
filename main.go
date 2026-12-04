package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
)

var secretPattern = regexp.MustCompile(`(?i)(password|passwd|token|secret|api[_-]?key|authorization)(\s*[:=]\s*)[^\s,;]+`)

func redact(line string) string {
	return secretPattern.ReplaceAllString(line, `${1}${2}[REDACTED]`)
}

func redactReader(input io.Reader) ([]string, error) {
	scanner := bufio.NewScanner(input)
	lines := make([]string, 0)
	for scanner.Scan() {
		lines = append(lines, redact(scanner.Text()))
	}
	return lines, scanner.Err()
}

func main() {
	jsonOutput := flag.Bool("json", false, "write a JSON array")
	flag.Parse()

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

	lines, err := redactReader(input)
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
