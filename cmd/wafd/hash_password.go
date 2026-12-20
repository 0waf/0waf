package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/0waf/0waf/internal/auth"
)

const hashPasswordUsage = `Usage: wafd hash-password

Read a password from stdin only and print its Argon2id PHC string to stdout.

Exactly one trailing newline (\n or \r\n) is stripped from stdin before
validation. Empty passwords, passwords containing NUL bytes, and passwords
longer than 1024 bytes are rejected with a non-secret error. Passwords are
never accepted on argv or through environment variables and are never logged.

Flags:
  -h, --help  Show this help and exit
`

// runHashPassword implements the offline `wafd hash-password` operator
// command. The plaintext password is read only from stdin and is never echoed
// or included in error messages.
func runHashPassword(
	args []string,
	stdin io.Reader,
	stdout, stderr io.Writer,
) error {
	fs := flag.NewFlagSet("hash-password", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), hashPasswordUsage)
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		// Do not echo unexpected positional values: a caller may have
		// mistakenly supplied a password on argv.
		return errors.New("hash-password: unexpected positional arguments")
	}

	password, err := readPasswordFromStdin(stdin)
	if err != nil {
		return fmt.Errorf("hash-password: %w", err)
	}

	encoded, err := auth.HashPassword(password, auth.DefaultParams())
	if err != nil {
		return fmt.Errorf("hash-password: hash password: %w", err)
	}
	if err := auth.ValidatePasswordHash(encoded); err != nil {
		return fmt.Errorf("hash-password: validate generated password hash: %w", err)
	}
	if _, err := io.WriteString(stdout, encoded+"\n"); err != nil {
		return fmt.Errorf("hash-password: write password hash: %w", err)
	}
	return nil
}

func readPasswordFromStdin(stdin io.Reader) (string, error) {
	// Read the maximum password plus a trailing \r\n, and one extra byte so
	// longer input cannot be truncated into a seemingly valid password that
	// happens to end in \r\n.
	const maxInputBytes = auth.MaxPasswordBytes + 3
	raw, err := io.ReadAll(io.LimitReader(stdin, maxInputBytes))
	if err != nil {
		return "", fmt.Errorf("read password from stdin: %w", err)
	}
	password := trimOneTrailingNewline(raw)
	if len(password) == 0 {
		return "", errors.New("password must not be empty")
	}
	if bytesContainNUL(password) {
		return "", errors.New("password must not contain NUL bytes")
	}
	if len(password) > auth.MaxPasswordBytes {
		return "", fmt.Errorf(
			"%w: password must not exceed %d bytes",
			auth.ErrPasswordTooLong,
			auth.MaxPasswordBytes,
		)
	}
	return string(password), nil
}

func bytesContainNUL(value []byte) bool {
	for _, b := range value {
		if b == 0 {
			return true
		}
	}
	return false
}

func trimOneTrailingNewline(raw []byte) []byte {
	if len(raw) >= 2 && raw[len(raw)-2] == '\r' && raw[len(raw)-1] == '\n' {
		return raw[:len(raw)-2]
	}
	if len(raw) >= 1 && raw[len(raw)-1] == '\n' {
		return raw[:len(raw)-1]
	}
	return raw
}
