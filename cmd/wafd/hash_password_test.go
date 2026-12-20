package main

import (
	"bytes"
	"errors"
	"flag"
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/auth"
)

func TestHashPasswordCommandValidStdin(t *testing.T) {
	t.Setenv("WAFD_ADMIN_PASSWORD", "env-value-must-not-be-used!")

	const password = "P7I-valid-password!"
	var stdout, stderr bytes.Buffer
	if err := runWithInput(
		[]string{"hash-password"},
		strings.NewReader(password+"\n"),
		&stdout,
		&stderr,
	); err != nil {
		t.Fatalf("hash-password: %v", err)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}

	output := stdout.String()
	if !strings.HasSuffix(output, "\n") {
		t.Fatalf("stdout = %q, want trailing newline", output)
	}
	if strings.Count(output, "\n") != 1 {
		t.Fatalf("stdout = %q, want a single PHC line", output)
	}
	encoded := strings.TrimSuffix(output, "\n")
	if err := auth.ValidatePasswordHash(encoded); err != nil {
		t.Fatalf("ValidatePasswordHash: %v", err)
	}
	if !strings.HasPrefix(encoded, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("hash did not use default params: %q", encoded)
	}
	if ok, err := auth.VerifyPassword(encoded, password); err != nil || !ok {
		t.Fatalf("VerifyPassword(trimmed password) = %v, %v; want true, nil", ok, err)
	}
	if ok, err := auth.VerifyPassword(encoded, password+"\n"); err != nil || ok {
		t.Fatalf("VerifyPassword(with newline) = %v, %v; want false, nil", ok, err)
	}
	if ok, err := auth.VerifyPassword(encoded, "env-value-must-not-be-used!"); err != nil || ok {
		t.Fatalf("VerifyPassword(env value) = %v, %v; want false, nil", ok, err)
	}
	for _, secret := range []string{password, "env-value-must-not-be-used!"} {
		if strings.Contains(stdout.String(), secret) || strings.Contains(stderr.String(), secret) {
			t.Fatalf("password plaintext %q leaked in output", secret)
		}
	}
}

func TestHashPasswordCommandCRLFTrimming(t *testing.T) {
	const password = "P7I-crlf-password!"
	var stdout, stderr bytes.Buffer
	if err := runWithInput(
		[]string{"hash-password"},
		strings.NewReader(password+"\r\n"),
		&stdout,
		&stderr,
	); err != nil {
		t.Fatalf("hash-password: %v", err)
	}
	encoded := strings.TrimSuffix(stdout.String(), "\n")
	if ok, err := auth.VerifyPassword(encoded, password); err != nil || !ok {
		t.Fatalf("VerifyPassword(CRLF-trimmed) = %v, %v; want true, nil", ok, err)
	}
	if ok, err := auth.VerifyPassword(encoded, password+"\r"); err != nil || ok {
		t.Fatalf("VerifyPassword(with carriage return) = %v, %v; want false, nil", ok, err)
	}
	if strings.Contains(stdout.String(), password) || strings.Contains(stderr.String(), password) {
		t.Fatalf("password plaintext leaked in output")
	}
}

func TestReadPasswordFromStdinTrimmingAndBoundaries(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr string
	}{
		{name: "no newline", input: "secret", want: "secret"},
		{name: "single lf", input: "secret\n", want: "secret"},
		{name: "single crlf", input: "secret\r\n", want: "secret"},
		{name: "lone cr retained", input: "secret\r", want: "secret\r"},
		{name: "only one newline stripped lf", input: "secret\n\n", want: "secret\n"},
		{name: "only one newline stripped crlf", input: "secret\r\n\n", want: "secret\r\n"},
		{
			name:  "exact max without newline",
			input: strings.Repeat("a", auth.MaxPasswordBytes),
			want:  strings.Repeat("a", auth.MaxPasswordBytes),
		},
		{
			name:  "exact max with lf",
			input: strings.Repeat("a", auth.MaxPasswordBytes) + "\n",
			want:  strings.Repeat("a", auth.MaxPasswordBytes),
		},
		{
			name:  "exact max with crlf",
			input: strings.Repeat("a", auth.MaxPasswordBytes) + "\r\n",
			want:  strings.Repeat("a", auth.MaxPasswordBytes),
		},
		{name: "empty", input: "", wantErr: "empty"},
		{name: "lf only", input: "\n", wantErr: "empty"},
		{name: "crlf only", input: "\r\n", wantErr: "empty"},
		{name: "nul byte", input: "before\x00after", wantErr: "NUL"},
		{name: "nul before newline", input: "before\x00after\n", wantErr: "NUL"},
		{
			name:    "max plus one",
			input:   strings.Repeat("a", auth.MaxPasswordBytes+1),
			wantErr: "exceed",
		},
		{
			name:    "max plus one with lf",
			input:   strings.Repeat("a", auth.MaxPasswordBytes+1) + "\n",
			wantErr: "exceed",
		},
		{
			name:    "max plus one with crlf",
			input:   strings.Repeat("a", auth.MaxPasswordBytes+1) + "\r\n",
			wantErr: "exceed",
		},
		{
			name:    "exact max with two lf",
			input:   strings.Repeat("a", auth.MaxPasswordBytes) + "\n\n",
			wantErr: "exceed",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			got, err := readPasswordFromStdin(strings.NewReader(test.input))
			if test.wantErr != "" {
				if err == nil {
					t.Fatalf("readPasswordFromStdin succeeded with %d bytes, want error", len(got))
				}
				if !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("error = %v, want substring %q", err, test.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("readPasswordFromStdin: %v", err)
			}
			if got != test.want {
				t.Fatalf("password = %q, want %q", got, test.want)
			}
		})
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) {
	return 0, errors.New("synthetic stdin failure")
}

func TestReadPasswordFromStdinReadError(t *testing.T) {
	_, err := readPasswordFromStdin(failingReader{})
	if err == nil || !strings.Contains(err.Error(), "read password from stdin") {
		t.Fatalf("readPasswordFromStdin error = %v, want stdin read error", err)
	}
}

func TestHashPasswordCommandRejectInputsWithoutLeaks(t *testing.T) {
	oversizeNoNewline := "P7I-OVERSIZE-MARKER-" + strings.Repeat(
		"a",
		auth.MaxPasswordBytes+1-len("P7I-OVERSIZE-MARKER-"),
	)
	oversizeWithLF := oversizeNoNewline + "\n"
	oversizeWithCRLF := oversizeNoNewline + "\r\n"
	oversizeHuge := "P7I-OVERSIZE-MARKER-" + strings.Repeat("b", 8192)

	tests := []struct {
		name       string
		input      string
		wantErr    string
		secretText string
	}{
		{
			name:    "empty",
			input:   "",
			wantErr: "empty",
		},
		{
			name:    "newline only",
			input:   "\n",
			wantErr: "empty",
		},
		{
			name:    "crlf only",
			input:   "\r\n",
			wantErr: "empty",
		},
		{
			name:       "nul byte",
			input:      "P7I-NUL-MARKER\x00value",
			wantErr:    "NUL",
			secretText: "P7I-NUL-MARKER",
		},
		{
			name:       "oversize no newline",
			input:      oversizeNoNewline,
			wantErr:    "exceed",
			secretText: "P7I-OVERSIZE-MARKER-",
		},
		{
			name:       "oversize with lf",
			input:      oversizeWithLF,
			wantErr:    "exceed",
			secretText: "P7I-OVERSIZE-MARKER-",
		},
		{
			name:       "oversize with crlf",
			input:      oversizeWithCRLF,
			wantErr:    "exceed",
			secretText: "P7I-OVERSIZE-MARKER-",
		},
		{
			name:       "oversize huge",
			input:      oversizeHuge,
			wantErr:    "exceed",
			secretText: "P7I-OVERSIZE-MARKER-",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			err := runWithInput(
				[]string{"hash-password"},
				strings.NewReader(test.input),
				&stdout,
				&stderr,
			)
			if err == nil {
				t.Fatal("hash-password succeeded, want rejection")
			}
			if !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("error = %v, want substring %q", err, test.wantErr)
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want empty on rejection", stdout.String())
			}
			if stderr.Len() != 0 {
				t.Fatalf("stderr = %q, want empty on rejection", stderr.String())
			}
			if test.secretText != "" {
				if strings.Contains(err.Error(), test.secretText) ||
					strings.Contains(stdout.String(), test.secretText) ||
					strings.Contains(stderr.String(), test.secretText) {
					t.Fatalf("rejected password leaked in error/output: %v", err)
				}
			}
		})
	}
}

func TestHashPasswordCommandHelpAndArgumentRejection(t *testing.T) {
	var stdout, stderr bytes.Buffer
	err := runWithInput(
		[]string{"hash-password", "--help"},
		strings.NewReader(""),
		&stdout,
		&stderr,
	)
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("hash-password --help: %v", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty on help", stdout.String())
	}
	for _, want := range []string{
		"Usage: wafd hash-password",
		"stdin",
		"1024",
		"never accepted on argv",
	} {
		if !strings.Contains(stderr.String(), want) {
			t.Fatalf("help output missing %q:\n%s", want, stderr.String())
		}
	}

	const argvSecret = "argv-password-must-not-appear"
	stdout.Reset()
	stderr.Reset()
	err = runWithInput(
		[]string{"hash-password", argvSecret},
		strings.NewReader("stdin-password\n"),
		&stdout,
		&stderr,
	)
	if err == nil || !strings.Contains(err.Error(), "unexpected positional arguments") {
		t.Fatalf("positional argument error = %v", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
	if strings.Contains(err.Error(), argvSecret) ||
		strings.Contains(stderr.String(), argvSecret) {
		t.Fatalf("positional argument plaintext leaked: %v / %s", err, stderr.String())
	}

	const flagSecret = "flag-password-value-must-not-appear"
	stdout.Reset()
	stderr.Reset()
	err = runWithInput(
		[]string{"hash-password", "--password=" + flagSecret},
		strings.NewReader("stdin-password\n"),
		&stdout,
		&stderr,
	)
	if err == nil || !strings.Contains(err.Error(), "flag provided but not defined") {
		t.Fatalf("unknown flag error = %v", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
	if strings.Contains(err.Error(), flagSecret) ||
		strings.Contains(stderr.String(), flagSecret) {
		t.Fatalf("flag value plaintext leaked: %v / %s", err, stderr.String())
	}
}
