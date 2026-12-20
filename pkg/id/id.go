// Package id creates stable typed identifiers for control-plane resources.
package id

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	sitePrefix        = "site_"
	listenerPrefix    = "listener_"
	certificatePrefix = "cert_"
	requestPrefix     = "req_"
	customRulePrefix  = "custom_"
	applyPrefix       = "apply_"
	banPrefix         = "ban_"
)

// NewSiteID returns a server-generated UUIDv7 with the site_ type prefix.
func NewSiteID() (string, error) {
	return newID(sitePrefix)
}

// NewListenerID returns a server-generated UUIDv7 with the listener_ prefix.
func NewListenerID() (string, error) {
	return newID(listenerPrefix)
}

// NewCertificateID returns a server-generated UUIDv7 with the cert_ prefix.
func NewCertificateID() (string, error) {
	return newID(certificatePrefix)
}

// NewRequestID returns a server-generated UUIDv7 request identifier.
func NewRequestID() (string, error) {
	return newID(requestPrefix)
}

// NewCustomRuleID returns a server-generated UUIDv7 with the custom_ prefix.
func NewCustomRuleID() (string, error) {
	return newID(customRulePrefix)
}

// NewApplyID returns a server-generated UUIDv7 with the apply_ prefix.
func NewApplyID() (string, error) {
	return newID(applyPrefix)
}

// NewBanID returns a server-generated UUIDv7 with the ban_ prefix.
func NewBanID() (string, error) {
	return newID(banPrefix)
}

func newID(prefix string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate %s id: %w", strings.TrimSuffix(prefix, "_"), err)
	}

	// UUIDv7 layout: 48-bit Unix milliseconds followed by random bits. The
	// version and RFC 4122 variant bits are set below.
	ms := uint64(nowUnixMilli())
	b[0] = byte(ms >> 40)
	b[1] = byte(ms >> 32)
	b[2] = byte(ms >> 24)
	b[3] = byte(ms >> 16)
	b[4] = byte(ms >> 8)
	b[5] = byte(ms)
	b[6] = 0x70 | (b[6] & 0x0f)
	b[8] = 0x80 | (b[8] & 0x3f)

	return prefix + formatUUID(b), nil
}

func formatUUID(b [16]byte) string {
	src := make([]byte, 32)
	hex.Encode(src, b[:])
	return string(src[0:8]) + "-" + string(src[8:12]) + "-" +
		string(src[12:16]) + "-" + string(src[16:20]) + "-" +
		string(src[20:32])
}
