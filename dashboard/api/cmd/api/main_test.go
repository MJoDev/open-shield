package main

import (
	"strings"
	"testing"
)

// The installer pipes the administrator password into `-hash-password -`, so
// what reaches bcrypt must be exactly what the operator typed: one trailing
// newline from `echo` dropped, everything else kept.
func TestReadPasswordKeepsWhatTheOperatorTyped(t *testing.T) {
	for _, c := range []struct {
		name, input, want string
	}{
		{"printf, no newline", "s3cret", "s3cret"},
		{"echo, one newline", "s3cret\n", "s3cret"},
		{"a CRLF line ending", "s3cret\r\n", "s3cret"},
		{"surrounding spaces", "  s3cret  \n", "  s3cret  "},
		{"only one newline is dropped", "s3cret\n\n", "s3cret\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := readPassword(strings.NewReader(c.input))
			if err != nil {
				t.Fatalf("readPassword: %v", err)
			}
			if got != c.want {
				t.Errorf("readPassword(%q) = %q, want %q", c.input, got, c.want)
			}
		})
	}
}

func TestReadPasswordRefusesAnEmptyPassword(t *testing.T) {
	for _, input := range []string{"", "\n"} {
		if _, err := readPassword(strings.NewReader(input)); err == nil {
			t.Errorf("readPassword(%q) accepted an empty password", input)
		}
	}
}
