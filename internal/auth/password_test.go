package auth

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func fastParams() Params {
	return Params{
		Memory:     1024,
		Time:       1,
		Threads:    1,
		SaltLength: 16,
		KeyLength:  32,
	}
}

func TestHashAndVerifyPassword(t *testing.T) {
	t.Parallel()

	encoded, err := HashPassword("correct horse battery staple", fastParams())
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(encoded, "$argon2id$v=19$m=1024,t=1,p=1$") {
		t.Fatalf("hash is not an Argon2id PHC string: %q", encoded)
	}
	if err := ValidatePasswordHash(encoded); err != nil {
		t.Fatalf("ValidatePasswordHash: %v", err)
	}

	ok, err := VerifyPassword(encoded, "correct horse battery staple")
	if err != nil {
		t.Fatalf("VerifyPassword: %v", err)
	}
	if !ok {
		t.Fatal("VerifyPassword rejected the correct password")
	}

	ok, err = VerifyPassword(encoded, "correct horse battery staplf")
	if err != nil {
		t.Fatalf("VerifyPassword wrong: %v", err)
	}
	if ok {
		t.Fatal("VerifyPassword accepted the wrong password")
	}

	second, err := HashPassword("correct horse battery staple", fastParams())
	if err != nil {
		t.Fatalf("HashPassword second: %v", err)
	}
	if second == encoded {
		t.Fatal("two password hashes used the same salt")
	}
}

func TestVerifyPasswordRejectsInvalidPHC(t *testing.T) {
	t.Parallel()

	salt := base64.RawStdEncoding.EncodeToString([]byte("0123456789abcdef"))
	key := base64.RawStdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	tests := []struct {
		name    string
		encoded string
	}{
		{name: "empty", encoded: ""},
		{name: "not argon2id", encoded: "$argon2i$v=19$m=1024,t=1,p=1$" + salt + "$" + key},
		{name: "wrong version", encoded: "$argon2id$v=18$m=1024,t=1,p=1$" + salt + "$" + key},
		{name: "missing params", encoded: "$argon2id$v=19$m=1024,t=1$" + salt + "$" + key},
		{name: "duplicate params", encoded: "$argon2id$v=19$m=1024,m=1024,t=1$" + salt + "$" + key},
		{name: "unknown param", encoded: "$argon2id$v=19$m=1024,t=1,p=1,x=1$" + salt + "$" + key},
		{name: "zero memory", encoded: "$argon2id$v=19$m=0,t=1,p=1$" + salt + "$" + key},
		{name: "negative time", encoded: "$argon2id$v=19$m=1024,t=-1,p=1$" + salt + "$" + key},
		{name: "huge memory", encoded: "$argon2id$v=19$m=99999999,t=1,p=1$" + salt + "$" + key},
		{name: "short salt", encoded: "$argon2id$v=19$m=1024,t=1,p=1$" +
			base64.RawStdEncoding.EncodeToString([]byte("short")) + "$" + key},
		{name: "short key", encoded: "$argon2id$v=19$m=1024,t=1,p=1$" + salt + "$" +
			base64.RawStdEncoding.EncodeToString([]byte("short"))},
		{name: "invalid base64", encoded: "$argon2id$v=19$m=1024,t=1,p=1$!!!$" + key},
		{name: "too many parts", encoded: "$argon2id$v=19$m=1024,t=1,p=1$" + salt + "$" + key + "$extra"},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if _, err := ParsePasswordHash(test.encoded); !errors.Is(err, ErrInvalidPasswordHash) {
				t.Fatalf("ParsePasswordHash error = %v, want ErrInvalidPasswordHash", err)
			}
			ok, err := VerifyPassword(test.encoded, "anything")
			if ok || !errors.Is(err, ErrInvalidPasswordHash) {
				t.Fatalf("VerifyPassword = %v, %v; want false, ErrInvalidPasswordHash", ok, err)
			}
		})
	}
}

func TestPasswordLengthLimit(t *testing.T) {
	t.Parallel()

	tooLong := strings.Repeat("a", MaxPasswordBytes+1)
	if _, err := HashPassword(tooLong, fastParams()); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("HashPassword error = %v, want ErrPasswordTooLong", err)
	}

	encoded, err := HashPassword("short", fastParams())
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	ok, err := VerifyPassword(encoded, tooLong)
	if err != nil {
		t.Fatalf("VerifyPassword oversized: %v", err)
	}
	if ok {
		t.Fatal("VerifyPassword accepted an oversized password")
	}
}

func TestDefaultParamsAreValid(t *testing.T) {
	t.Parallel()

	params := DefaultParams()
	if params.Memory != 65536 || params.Time != 3 || params.Threads != 2 {
		t.Fatalf("unexpected default params: %+v", params)
	}
	encoded, err := HashPassword("startup-secret", params)
	if err != nil {
		t.Fatalf("HashPassword default params: %v", err)
	}
	if err := ValidatePasswordHash(encoded); err != nil {
		t.Fatalf("ValidatePasswordHash default params: %v", err)
	}
	ok, err := VerifyPassword(encoded, "startup-secret")
	if err != nil || !ok {
		t.Fatalf("VerifyPassword default params = %v, %v; want true, nil", ok, err)
	}
}
