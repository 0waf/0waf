package domain

import (
	"strings"
	"testing"
)

func TestNormalizeCustomConfigTokenBoundaries(t *testing.T) {
	t.Parallel()

	valid := []string{
		"location /x#y {\n    return 200;\n}",
		"add_header X-Test $host${uri};",
		"add_header X-Test foo}bar;",
		`add_header X-Test "a;b#c{d}";`,
		"# comment with unmatched '{'\nadd_header X-Test 1;",
	}
	for _, input := range valid {
		if _, err := NormalizeCustomConfig(input); err != nil {
			t.Fatalf("NormalizeCustomConfig(%q) = %v", input, err)
		}
	}

	invalid := []struct {
		input string
		want  string
	}{
		{input: "location /x#y {\n", want: "unbalanced braces"},
		{input: "add_header X-Test ${uri} {", want: "unbalanced braces"},
		{input: "}", want: "unbalanced closing brace"},
		{input: "add_header X-Test \"open;", want: "unterminated quote"},
	}
	for _, test := range invalid {
		if _, err := NormalizeCustomConfig(test.input); err == nil ||
			!strings.Contains(err.Error(), test.want) {
			t.Fatalf("NormalizeCustomConfig(%q) error = %v, want %q",
				test.input, err, test.want)
		}
	}
}
