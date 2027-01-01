package main

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestCommandInput(t *testing.T) {
	for _, n := range []int{maxCommandInput - 1, maxCommandInput, maxCommandInput + 1} {
		input := strings.Repeat("x", n-3) + "中"
		got, err := commandInput(nil, true, strings.NewReader(input))
		if n <= maxCommandInput && (err != nil || got != input) || n > maxCommandInput && (err == nil || got != "") {
			t.Fatalf("length %d got %d bytes, err=%v", n, len(got), err)
		}
	}
	r := io.MultiReader(strings.NewReader("whoami"), iotest.ErrReader(io.ErrUnexpectedEOF))
	if got, err := commandInput(nil, true, r); got != "" || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("partial read accepted")
	}
	for _, s := range []string{"", "\ufeff  \r\n", "\t\n\n"} {
		if _, err := commandInput(nil, true, strings.NewReader(s)); err == nil {
			t.Fatal("blank command accepted")
		}
	}
	s, err := commandInput(nil, true, strings.NewReader("whoami\n\n"))
	if err != nil || s != "whoami\n" || evaluateExec(s).Tier != tierConfirm {
		t.Fatal("extra newline lost")
	}
}
