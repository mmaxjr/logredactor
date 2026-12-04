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
	got, err := redactReader(strings.NewReader("token=one\nstatus=ok\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"token=[REDACTED]", "status=ok"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
