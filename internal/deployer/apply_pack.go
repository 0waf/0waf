package deployer

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"os"

	"github.com/0waf/0waf/pkg/pack"
)

// packFileAndPayloadSHA256 verifies path is a readable regular Pack v2
// file and returns both the full-file SHA-256 and the verified payload
// SHA-256. Returning ok=false keeps non-pack fixtures and malformed candidates
// on the legacy exact-match path; real NGINX -t rejects malformed packs.
func packFileAndPayloadSHA256(path string) (string, string, bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", "", false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", "", false, nil
	}
	if info.Size() < int64(pack.HeaderSize) || info.Size() > defaultMaxPackBytes {
		return "", "", false, nil
	}

	file, err := os.Open(path)
	if err != nil {
		return "", "", false, err
	}
	defer file.Close()

	openedInfo, err := file.Stat()
	if err != nil {
		return "", "", false, err
	}
	if !openedInfo.Mode().IsRegular() || openedInfo.Size() != info.Size() {
		return "", "", false, nil
	}
	header := make([]byte, pack.HeaderSize)
	if _, err := io.ReadFull(file, header); err != nil {
		return "", "", false, err
	}
	if string(header[:len(pack.Magic)]) != pack.Magic {
		return "", "", false, nil
	}
	version := binary.LittleEndian.Uint16(header[pack.VersionOffset:pack.HeaderSizeOffset])
	if version != pack.FormatVersionV2 {
		return "", "", false, nil
	}
	if binary.LittleEndian.Uint16(header[pack.HeaderSizeOffset:pack.FlagsOffset]) != pack.HeaderSize {
		return "", "", false, nil
	}
	payloadLen := binary.LittleEndian.Uint64(header[pack.PayloadLenOffset:pack.PayloadHashOffset])
	if payloadLen != uint64(openedInfo.Size()-int64(pack.HeaderSize)) {
		return "", "", false, nil
	}
	fileHasher := sha256.New()
	if _, err := fileHasher.Write(header); err != nil {
		return "", "", false, err
	}
	payloadHasher := sha256.New()
	if _, err := io.Copy(io.MultiWriter(fileHasher, payloadHasher), file); err != nil {
		return "", "", false, err
	}
	payloadSum := payloadHasher.Sum(nil)
	if !bytes.Equal(payloadSum, header[pack.PayloadHashOffset:pack.BuildIDOffset]) {
		return "", "", false, nil
	}
	return formatSHA256(fileHasher.Sum(nil)), formatSHA256(payloadSum), true, nil
}

// packPayloadSHA256 extracts the SHA-256 of a valid Pack v2 payload. The
// NGINX module reports this payload identity in /__waf/status pack_id while
// the deployment record stores the SHA-256 of the complete pack file.
func packPayloadSHA256(path string) (string, bool, error) {
	_, payloadSHA256, ok, err := packFileAndPayloadSHA256(path)
	return payloadSHA256, ok, err
}

// PackPayloadSHA256 is the exported form of packPayloadSHA256 used by
// read-only drift inspection.
func PackPayloadSHA256(path string) (string, bool, error) {
	return packPayloadSHA256(path)
}

// PackIdentityMatches reports whether observedPackID identifies the pack
// artifact for an active deployment. Exact equality with expectedPackSHA256 is
// accepted for legacy/fake deployments without requiring a readable artifact.
// Otherwise packPath must be a readable regular Pack v2 file whose full-file
// SHA-256 equals expectedPackSHA256 and whose verified payload SHA-256 equals
// observedPackID. An unreadable, malformed, or hash-mismatched pack artifact is
// never trusted as a match.
func PackIdentityMatches(packPath, expectedPackSHA256, observedPackID string) bool {
	if expectedPackSHA256 == "" || observedPackID == "" {
		return false
	}
	if observedPackID == expectedPackSHA256 {
		return true
	}
	if packPath == "" {
		return false
	}
	fileSHA256, payloadSHA256, ok, err := packFileAndPayloadSHA256(packPath)
	if err != nil || !ok {
		return false
	}
	return fileSHA256 == expectedPackSHA256 && payloadSHA256 == observedPackID
}
