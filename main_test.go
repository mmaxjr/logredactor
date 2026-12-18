package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	got := redact("user=marcos token=abc123 password: hunter2 status=ok")
	want := "user=marcos token=[REDACTED] password: [REDACTED] status=ok"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRedactReader(t *testing.T) {
	got, err := redactReader(strings.NewReader("token=one\nstatus=ok\n"), secretPattern)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"token=[REDACTED]", "status=ok"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestRulesSelectPatterns(t *testing.T) {
	pattern, err := compileRules("token")
	if err != nil {
		t.Fatal(err)
	}
	got := redactWith("token=one password=two", pattern)
	if got != "token=[REDACTED] password=two" {
		t.Fatalf("got %q", got)
	}
}

func TestAdditionalRulesRedactInfrastructureCredentials(t *testing.T) {
	pattern, err := compileRules("cookie,client-secret,private-key")
	if err != nil {
		t.Fatal(err)
	}
	got := redactWith("cookie=abc client_secret=def private-key=ghi token=kept", pattern)
	want := "cookie=[REDACTED] client_secret=[REDACTED] private-key=[REDACTED] token=kept"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRedactReaderHandlesLongLines(t *testing.T) {
	longValue := strings.Repeat("x", 128*1024)
	lines, err := redactReader(strings.NewReader("message="+longValue+" token=secret\n"), secretPattern)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1 || !strings.HasSuffix(lines[0], "token=[REDACTED]") {
		t.Fatalf("unexpected long line result: %d lines", len(lines))
	}
}
