package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const maxCommandInput = 1 << 20

// Keep the command reviewed by the gate identical to the submitted text.
// PowerShell and other native pipelines append one transport line ending.
func commandInput(args []string, stdin bool, r io.Reader) (string, error) {
	if !stdin {
		return strings.TrimSpace(strings.Join(args, " ")), nil
	}
	if len(args) != 0 {
		return "", errors.New("--stdin cannot be combined with command arguments")
	}
	b, err := io.ReadAll(io.LimitReader(r, maxCommandInput+1))
	if err != nil {
		return "", fmt.Errorf("read stdin: %w", err)
	}
	if len(b) > maxCommandInput {
		return "", errors.New("command stdin exceeds 1 MiB")
	}
	if !utf8.Valid(b) {
		return "", errors.New("command stdin must be UTF-8")
	}
	line := strings.TrimPrefix(string(b), "\ufeff")
	if strings.ContainsRune(line, 0) {
		return "", errors.New("command stdin contains NUL; use UTF-8 text")
	}
	if strings.HasSuffix(line, "\n") {
		line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	}
	if strings.TrimSpace(line) == "" {
		return "", errors.New("empty command on stdin")
	}
	return line, nil
}
