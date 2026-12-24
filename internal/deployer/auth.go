package deployer

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// AuthSecretBytes is the required deployer response authentication key size.
	AuthSecretBytes = 32

	authSecretHexLength = AuthSecretBytes * 2
	maxAuthSecretBytes  = 4096
)

// LoadAuthSecretFile reads a 32-byte deployer server authentication key from a
// regular, non-symlink file that is not writable or executable by its group and
// has no permissions for other users. The file may contain 64 hex characters
// or standard base64 with optional surrounding whitespace.
func LoadAuthSecretFile(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("deployer auth secret file path is required")
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path ||
		path == string(filepath.Separator) {
		return nil, errors.New("deployer auth secret file path must be absolute, clean, and non-root")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect deployer auth secret file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("deployer auth secret file must not be a symbolic link")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("deployer auth secret file must be a regular file")
	}
	if perm := info.Mode().Perm(); perm&0o027 != 0 {
		return nil, fmt.Errorf(
			"deployer auth secret file must not be group-writable/executable or accessible to others (got %04o)",
			perm,
		)
	}
	if info.Size() <= 0 || info.Size() > maxAuthSecretBytes {
		return nil, fmt.Errorf("deployer auth secret file size %d is invalid", info.Size())
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open deployer auth secret file: %w", err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxAuthSecretBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read deployer auth secret file: %w", err)
	}
	if len(data) > maxAuthSecretBytes {
		return nil, errors.New("deployer auth secret file is too large")
	}
	trimmed := strings.TrimSpace(string(data))
	if len(trimmed) == authSecretHexLength {
		decoded, decodeErr := hex.DecodeString(trimmed)
		if decodeErr == nil && len(decoded) == AuthSecretBytes {
			return decoded, nil
		}
	}
	if decoded, decodeErr := base64.StdEncoding.DecodeString(trimmed); decodeErr == nil &&
		len(decoded) == AuthSecretBytes {
		return decoded, nil
	}
	return nil, errors.New(
		"deployer auth secret file must contain a 32-byte key as 64 hex characters or standard base64",
	)
}

func responseAuthPayload(resp Response) ([]byte, error) {
	copy := resp
	copy.ServerAuth = ""
	payload, err := json.Marshal(copy)
	if err != nil {
		return nil, fmt.Errorf("encode deployer response auth payload: %w", err)
	}
	return payload, nil
}

func signResponse(resp Response, secret []byte) (Response, error) {
	if len(secret) != AuthSecretBytes {
		return Response{}, errors.New("deployer auth secret must be 32 bytes")
	}
	payload, err := responseAuthPayload(resp)
	if err != nil {
		return Response{}, err
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(payload)
	resp.ServerAuth = hex.EncodeToString(mac.Sum(nil))
	return resp, nil
}

func verifyResponseAuth(resp Response, secret []byte) error {
	if len(secret) != AuthSecretBytes {
		return errors.New("deployer auth secret must be 32 bytes")
	}
	if resp.ServerAuth == "" {
		return errors.New("deployer response is missing server authentication")
	}
	provided, err := hex.DecodeString(resp.ServerAuth)
	if err != nil || len(provided) != sha256.Size {
		return errors.New("deployer response server authentication is malformed")
	}
	payload, err := responseAuthPayload(resp)
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(payload)
	if !hmac.Equal(provided, mac.Sum(nil)) {
		return errors.New("deployer response server authentication is invalid")
	}
	return nil
}
