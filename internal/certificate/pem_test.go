package certificate

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

type generatedCert struct {
	certPEM []byte
	keyPEM  []byte
	cert    *x509.Certificate
	signer  crypto.Signer
}

func marshalPrivateKeyPEM(t *testing.T, signer crypto.Signer, encoding string) []byte {
	t.Helper()
	switch key := signer.(type) {
	case *rsa.PrivateKey:
		if encoding == "pkcs1" {
			return pem.EncodeToMemory(&pem.Block{
				Type:  "RSA PRIVATE KEY",
				Bytes: x509.MarshalPKCS1PrivateKey(key),
			})
		}
	case *ecdsa.PrivateKey:
		if encoding == "sec1" {
			der, err := x509.MarshalECPrivateKey(key)
			if err != nil {
				t.Fatalf("MarshalECPrivateKey: %v", err)
			}
			return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		}
	}
	der, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func selfSignedCertificate(
	t *testing.T,
	signer crypto.Signer,
	template *x509.Certificate,
	keyEncoding string,
) generatedCert {
	t.Helper()
	der, err := x509.CreateCertificate(
		rand.Reader,
		template,
		template,
		signer.Public(),
		signer,
	)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return generatedCert{
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  marshalPrivateKeyPEM(t, signer, keyEncoding),
		cert:    cert,
		signer:  signer,
	}
}

func testCertificateTemplate(
	notBefore time.Time,
	notAfter time.Time,
	commonName string,
) *x509.Certificate {
	uri, _ := url.Parse("spiffe://example.com/waf/test")
	return &x509.Certificate{
		SerialNumber: big.NewInt(0x1234abcd),
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"WAF Test"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"example.com", "www.example.com"},
		IPAddresses:           []net.IP{net.ParseIP("192.0.2.10")},
		EmailAddresses:        []string{"ops@example.com"},
		URIs:                  []*url.URL{uri},
	}
}

func TestValidatePEMAlgorithms(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	notBefore := now.Add(-time.Hour)
	notAfter := now.Add(24 * time.Hour)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}

	tests := []struct {
		name        string
		signer      crypto.Signer
		keyEncoding string
	}{
		{name: "rsa pkcs8", signer: rsaKey, keyEncoding: "pkcs8"},
		{name: "rsa pkcs1", signer: rsaKey, keyEncoding: "pkcs1"},
		{name: "ecdsa pkcs8", signer: ecKey, keyEncoding: "pkcs8"},
		{name: "ecdsa sec1", signer: ecKey, keyEncoding: "sec1"},
		{name: "ed25519 pkcs8", signer: edKey, keyEncoding: "pkcs8"},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			material := selfSignedCertificate(
				t,
				test.signer,
				testCertificateTemplate(notBefore, notAfter, "example.com"),
				test.keyEncoding,
			)
			validated, err := ValidatePEM(
				append([]byte("\n"), material.certPEM...),
				append([]byte("  \n"), material.keyPEM...),
				now,
			)
			if err != nil {
				t.Fatalf("ValidatePEM: %v", err)
			}
			if validated.CommonName != "example.com" {
				t.Fatalf("common name = %q", validated.CommonName)
			}
			if validated.Issuer == "" || validated.Serial != "1234abcd" {
				t.Fatalf("issuer=%q serial=%q", validated.Issuer, validated.Serial)
			}
			if validated.ChainLength != 1 {
				t.Fatalf("chain length = %d", validated.ChainLength)
			}
			if validated.Status != CertificateStatusValid ||
				validated.Expired || validated.NotYetValid {
				t.Fatalf("status = %q expired=%v notYetValid=%v",
					validated.Status, validated.Expired, validated.NotYetValid)
			}
			if len(validated.SANs.DNSNames) != 2 ||
				validated.SANs.DNSNames[0] != "example.com" ||
				len(validated.SANs.IPAddresses) != 1 ||
				validated.SANs.IPAddresses[0] != "192.0.2.10" ||
				len(validated.SANs.EmailAddresses) != 1 ||
				len(validated.SANs.URIs) != 1 ||
				validated.SANs.URIs[0] != "spiffe://example.com/waf/test" {
				t.Fatalf("SANs = %+v", validated.SANs)
			}
			leafSum := sha256.Sum256(material.cert.Raw)
			if validated.FingerprintSHA256 != hex.EncodeToString(leafSum[:]) {
				t.Fatalf("fingerprint = %q", validated.FingerprintSHA256)
			}
			certSum := sha256.Sum256(validated.CertificatePEM)
			if validated.CertSHA256 != hex.EncodeToString(certSum[:]) {
				t.Fatalf("cert sha = %q", validated.CertSHA256)
			}
			if !bytes.Equal(validated.PrivateKeyPEM, material.keyPEM) {
				t.Fatalf("canonical private key PEM changed")
			}
			if !validated.NotBefore.Equal(notBefore) || !validated.NotAfter.Equal(notAfter) {
				t.Fatalf("validity = %v .. %v", validated.NotBefore, validated.NotAfter)
			}
		})
	}
}

func TestValidatePEMChain(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "WAF Test CA", Organization: []string{"WAF Test"}},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	ca := selfSignedCertificate(t, caKey, caTemplate, "sec1")

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("leaf key: %v", err)
	}
	leafTemplate := testCertificateTemplate(now.Add(-time.Hour), now.Add(time.Hour), "chain.example.com")
	leafDER, err := x509.CreateCertificate(
		rand.Reader,
		leafTemplate,
		ca.cert,
		leafKey.Public(),
		ca.signer,
	)
	if err != nil {
		t.Fatalf("CreateCertificate leaf: %v", err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	leafKeyPEM := marshalPrivateKeyPEM(t, leafKey, "sec1")

	validated, err := ValidatePEM(append(leafPEM, ca.certPEM...), leafKeyPEM, now)
	if err != nil {
		t.Fatalf("ValidatePEM chain: %v", err)
	}
	if validated.ChainLength != 2 {
		t.Fatalf("chain length = %d, want 2", validated.ChainLength)
	}
	if validated.CommonName != "chain.example.com" {
		t.Fatalf("common name = %q", validated.CommonName)
	}
	if validated.Issuer != ca.cert.Subject.String() {
		t.Fatalf("issuer = %q, want %q", validated.Issuer, ca.cert.Subject.String())
	}
}

func TestValidatePEMExpiryPolicy(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	cases := []struct {
		name        string
		notBefore   time.Time
		notAfter    time.Time
		wantStatus  string
		wantExpired bool
		wantNotYet  bool
	}{
		{
			name:       "valid",
			notBefore:  now.Add(-time.Hour),
			notAfter:   now.Add(time.Hour),
			wantStatus: CertificateStatusValid,
		},
		{
			name:        "expired accepted with flag",
			notBefore:   now.Add(-2 * time.Hour),
			notAfter:    now.Add(-time.Hour),
			wantStatus:  CertificateStatusExpired,
			wantExpired: true,
		},
		{
			name:       "not yet valid accepted with flag",
			notBefore:  now.Add(time.Hour),
			notAfter:   now.Add(2 * time.Hour),
			wantStatus: CertificateStatusNotYetValid,
			wantNotYet: true,
		},
	}
	for _, test := range cases {
		test := test
		t.Run(test.name, func(t *testing.T) {
			material := selfSignedCertificate(
				t,
				key,
				testCertificateTemplate(test.notBefore, test.notAfter, "example.com"),
				"pkcs8",
			)
			validated, err := ValidatePEM(material.certPEM, material.keyPEM, now)
			if err != nil {
				t.Fatalf("ValidatePEM rejected certificate with %s window: %v", test.name, err)
			}
			if validated.Status != test.wantStatus ||
				validated.Expired != test.wantExpired ||
				validated.NotYetValid != test.wantNotYet {
				t.Fatalf("status=%q expired=%v notYetValid=%v",
					validated.Status, validated.Expired, validated.NotYetValid)
			}
		})
	}

	if status, expired, notYet := ValidityStatus(now, now, now); status != CertificateStatusValid || expired || notYet {
		t.Fatalf("zero-width validity = %q %v %v", status, expired, notYet)
	}
	if status, expired, _ := ValidityStatus(now.Add(-time.Second), now, now.Add(time.Nanosecond)); status != CertificateStatusExpired || !expired {
		t.Fatalf("boundary expired status = %q %v", status, expired)
	}
	if status, _, notYet := ValidityStatus(now.Add(time.Nanosecond), now.Add(time.Hour), now); status != CertificateStatusNotYetValid || !notYet {
		t.Fatalf("boundary not-yet-valid status = %q %v", status, notYet)
	}
}

func TestValidatePEMRejectsMalformedMismatchedAndOversized(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	key1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key1: %v", err)
	}
	key2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key2: %v", err)
	}
	good := selfSignedCertificate(
		t,
		key1,
		testCertificateTemplate(now.Add(-time.Hour), now.Add(time.Hour), "example.com"),
		"pkcs8",
	)
	other := selfSignedCertificate(
		t,
		key2,
		testCertificateTemplate(now.Add(-time.Hour), now.Add(time.Hour), "other.example.com"),
		"pkcs8",
	)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	rsaPKCS8 := marshalPrivateKeyPEM(t, rsaKey, "pkcs8")
	rsaBlock, _ := pem.Decode(rsaPKCS8)

	tests := []struct {
		name    string
		certPEM []byte
		keyPEM  []byte
		wantErr error
	}{
		{name: "empty certificate", certPEM: nil, keyPEM: good.keyPEM, wantErr: ErrInvalidCertificatePEM},
		{name: "empty private key", certPEM: good.certPEM, keyPEM: nil, wantErr: ErrInvalidPrivateKeyPEM},
		{name: "certificate garbage", certPEM: []byte("not a certificate"), keyPEM: good.keyPEM, wantErr: ErrInvalidCertificatePEM},
		{
			name:    "certificate truncated",
			certPEM: bytes.TrimSuffix(good.certPEM, []byte("-----END CERTIFICATE-----\n")),
			keyPEM:  good.keyPEM,
			wantErr: ErrInvalidCertificatePEM,
		},
		{
			name:    "certificate trailing garbage",
			certPEM: append(append([]byte{}, good.certPEM...), []byte("trailing garbage\n")...),
			keyPEM:  good.keyPEM,
			wantErr: ErrInvalidCertificatePEM,
		},
		{
			name: "certificate wrong block type",
			certPEM: pem.EncodeToMemory(&pem.Block{
				Type:  "PUBLIC KEY",
				Bytes: good.cert.Raw,
			}),
			keyPEM:  good.keyPEM,
			wantErr: ErrInvalidCertificatePEM,
		},
		{name: "private key garbage", certPEM: good.certPEM, keyPEM: []byte("not a key"), wantErr: ErrInvalidPrivateKeyPEM},
		{
			name:    "private key truncated",
			certPEM: good.certPEM,
			keyPEM:  bytes.TrimSuffix(good.keyPEM, []byte("-----END PRIVATE KEY-----\n")),
			wantErr: ErrInvalidPrivateKeyPEM,
		},
		{
			name:    "multiple private key blocks",
			certPEM: good.certPEM,
			keyPEM:  append(append([]byte{}, good.keyPEM...), other.keyPEM...),
			wantErr: ErrInvalidPrivateKeyPEM,
		},
		{
			name:    "mismatched private key",
			certPEM: good.certPEM,
			keyPEM:  other.keyPEM,
			wantErr: ErrKeyCertificateMismatch,
		},
		{
			name:    "oversized certificate PEM",
			certPEM: bytes.Repeat([]byte("A"), MaxCertificatePEMBytes+1),
			keyPEM:  good.keyPEM,
			wantErr: ErrInvalidCertificatePEM,
		},
		{
			name:    "oversized private key PEM",
			certPEM: good.certPEM,
			keyPEM:  bytes.Repeat([]byte("A"), MaxPrivateKeyPEMBytes+1),
			wantErr: ErrInvalidPrivateKeyPEM,
		},
		{
			name:    "encrypted legacy PEM key",
			certPEM: good.certPEM,
			keyPEM: []byte("-----BEGIN RSA PRIVATE KEY-----\n" +
				"Proc-Type: 4,ENCRYPTED\n" +
				"DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n" +
				"AAAA\n" +
				"-----END RSA PRIVATE KEY-----\n"),
			wantErr: ErrEncryptedPrivateKey,
		},
		{
			name:    "encrypted PKCS8 key",
			certPEM: good.certPEM,
			keyPEM: pem.EncodeToMemory(&pem.Block{
				Type:  "ENCRYPTED PRIVATE KEY",
				Bytes: rsaBlock.Bytes,
			}),
			wantErr: ErrEncryptedPrivateKey,
		},
		{
			name:    "unsupported private key type",
			certPEM: good.certPEM,
			keyPEM: pem.EncodeToMemory(&pem.Block{
				Type:  "DSA PRIVATE KEY",
				Bytes: rsaBlock.Bytes,
			}),
			wantErr: ErrInvalidPrivateKeyPEM,
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			_, err := ValidatePEM(test.certPEM, test.keyPEM, now)
			if err == nil {
				t.Fatal("ValidatePEM accepted invalid input")
			}
			if test.wantErr != nil && !errors.Is(err, test.wantErr) {
				t.Fatalf("error = %v, want %v", err, test.wantErr)
			}
			message := err.Error()
			if strings.Contains(message, "PRIVATE KEY-----") ||
				strings.Contains(message, rsaBase64Body(rsaPKCS8)) {
				t.Fatalf("error leaked PEM/key material: %v", err)
			}
			if test.name == "encrypted legacy PEM key" ||
				test.name == "encrypted PKCS8 key" {
				if !strings.Contains(strings.ToLower(message), "encrypted") {
					t.Fatalf("encrypted key error is unclear: %v", err)
				}
			}
		})
	}
}

func rsaBase64Body(pemBytes []byte) string {
	block, _ := pem.Decode(pemBytes)
	if block == nil || len(block.Bytes) < 24 {
		return ""
	}
	return strings.TrimSpace(strings.Split(string(pem.EncodeToMemory(block)), "\n")[1])[:24]
}
