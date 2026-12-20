package certificate

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// MaxCertificatePEMBytes bounds the accepted certificate chain PEM input.
	MaxCertificatePEMBytes = 64 << 10
	// MaxPrivateKeyPEMBytes bounds the accepted private key PEM input.
	MaxPrivateKeyPEMBytes = 64 << 10
	// MaxChainLength bounds the number of certificates in an imported chain.
	MaxChainLength = 32

	maxPEMBlocks = 64

	CertificateStatusValid       = "valid"
	CertificateStatusExpired     = "expired"
	CertificateStatusNotYetValid = "not_yet_valid"
)

var (
	// ErrInvalidCertificatePEM reports a malformed, oversized, or unsupported
	// certificate chain PEM.
	ErrInvalidCertificatePEM = errors.New("invalid certificate PEM")
	// ErrInvalidPrivateKeyPEM reports a malformed, oversized, or unsupported
	// private key PEM.
	ErrInvalidPrivateKeyPEM = errors.New("invalid private key PEM")
	// ErrEncryptedPrivateKey reports an encrypted PEM private key.
	ErrEncryptedPrivateKey = errors.New("encrypted private keys are not supported")
	// ErrKeyCertificateMismatch reports a private key that does not match the
	// leaf certificate public key.
	ErrKeyCertificateMismatch = errors.New("private key does not match leaf certificate")
)

// SANs is the structured subject alternative name metadata stored as JSON.
type SANs struct {
	DNSNames       []string `json:"dns_names"`
	IPAddresses    []string `json:"ip_addresses"`
	EmailAddresses []string `json:"email_addresses"`
	URIs           []string `json:"uris"`
}

// Validated contains the strict parse result for one certificate/key pair.
type Validated struct {
	CommonName        string
	SANs              SANs
	SANsJSON          []byte
	Issuer            string
	Serial            string
	NotBefore         time.Time
	NotAfter          time.Time
	FingerprintSHA256 string
	ChainLength       int
	CertificatePEM    []byte
	CertSHA256        string
	PrivateKeyPEM     []byte
	Expired           bool
	NotYetValid       bool
	Status            string
}

// ValidatePEM strictly validates a certificate chain and private key PEM.
//
// Expired and not-yet-valid certificates are accepted and reported with an
// explicit status ("expired", "not_yet_valid", or "valid") rather than being
// rejected at import, so operators can inspect and stage certificates whose
// validity window does not yet cover the current time. Callers that require a
// currently valid certificate can check the returned status.
func ValidatePEM(certificatePEM, privateKeyPEM []byte, now time.Time) (Validated, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	certBlocks, err := decodeStrictPEM(certificatePEM, MaxCertificatePEMBytes)
	if err != nil {
		return Validated{}, fmt.Errorf("%w: certificate_pem: %v", ErrInvalidCertificatePEM, err)
	}
	if len(certBlocks) > MaxChainLength {
		return Validated{}, fmt.Errorf(
			"%w: certificate_pem: chain has %d certificates, exceeds %d",
			ErrInvalidCertificatePEM,
			len(certBlocks),
			MaxChainLength,
		)
	}

	certs := make([]*x509.Certificate, 0, len(certBlocks))
	for index, block := range certBlocks {
		if block.Type != "CERTIFICATE" {
			return Validated{}, fmt.Errorf(
				"%w: certificate_pem: block %d has type %q, want CERTIFICATE",
				ErrInvalidCertificatePEM,
				index+1,
				block.Type,
			)
		}
		if len(block.Headers) != 0 {
			return Validated{}, fmt.Errorf(
				"%w: certificate_pem: block %d has unexpected PEM headers",
				ErrInvalidCertificatePEM,
				index+1,
			)
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return Validated{}, fmt.Errorf(
				"%w: certificate_pem: block %d: %v",
				ErrInvalidCertificatePEM,
				index+1,
				err,
			)
		}
		if parsed.NotAfter.Before(parsed.NotBefore) {
			return Validated{}, fmt.Errorf(
				"%w: certificate_pem: block %d has not_after before not_before",
				ErrInvalidCertificatePEM,
				index+1,
			)
		}
		certs = append(certs, parsed)
	}
	leaf := certs[0]

	keyBlocks, err := decodeStrictPEM(privateKeyPEM, MaxPrivateKeyPEMBytes)
	if err != nil {
		return Validated{}, fmt.Errorf("%w: private_key_pem: %v", ErrInvalidPrivateKeyPEM, err)
	}
	if len(keyBlocks) != 1 {
		return Validated{}, fmt.Errorf(
			"%w: private_key_pem: must contain exactly one PEM block, found %d",
			ErrInvalidPrivateKeyPEM,
			len(keyBlocks),
		)
	}
	keyBlock := keyBlocks[0]
	if keyBlock.Type == "ENCRYPTED PRIVATE KEY" || hasEncryptedPEMHeaders(keyBlock.Headers) {
		return Validated{}, fmt.Errorf("%w: %w", ErrInvalidPrivateKeyPEM, ErrEncryptedPrivateKey)
	}
	if len(keyBlock.Headers) != 0 {
		return Validated{}, fmt.Errorf(
			"%w: private_key_pem: unexpected PEM headers",
			ErrInvalidPrivateKeyPEM,
		)
	}

	signer, err := parsePrivateKey(keyBlock)
	if err != nil {
		return Validated{}, fmt.Errorf("%w: private_key_pem: %v", ErrInvalidPrivateKeyPEM, err)
	}
	if err := matchPublicKeys(signer, leaf); err != nil {
		return Validated{}, err
	}

	var certPEM bytes.Buffer
	for _, cert := range certs {
		if err := pem.Encode(&certPEM, &pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert.Raw,
		}); err != nil {
			return Validated{}, fmt.Errorf("%w: encode certificate: %v", ErrInvalidCertificatePEM, err)
		}
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  keyBlock.Type,
		Bytes: keyBlock.Bytes,
	})
	if len(keyPEM) == 0 {
		return Validated{}, fmt.Errorf("%w: encode private key", ErrInvalidPrivateKeyPEM)
	}

	sans := SANs{
		DNSNames:       append([]string{}, leaf.DNSNames...),
		IPAddresses:    make([]string, 0, len(leaf.IPAddresses)),
		EmailAddresses: append([]string{}, leaf.EmailAddresses...),
		URIs:           make([]string, 0, len(leaf.URIs)),
	}
	for _, address := range leaf.IPAddresses {
		sans.IPAddresses = append(sans.IPAddresses, address.String())
	}
	for _, uri := range leaf.URIs {
		sans.URIs = append(sans.URIs, uri.String())
	}
	sansJSON, err := json.Marshal(sans)
	if err != nil {
		return Validated{}, fmt.Errorf("encode certificate SANs: %w", err)
	}

	leafSum := sha256.Sum256(leaf.Raw)
	certSum := sha256.Sum256(certPEM.Bytes())
	status, expired, notYetValid := ValidityStatus(leaf.NotBefore, leaf.NotAfter, now)

	serial := "0"
	if leaf.SerialNumber != nil {
		serial = strings.ToLower(leaf.SerialNumber.Text(16))
	}

	return Validated{
		CommonName:        leaf.Subject.CommonName,
		SANs:              sans,
		SANsJSON:          sansJSON,
		Issuer:            leaf.Issuer.String(),
		Serial:            serial,
		NotBefore:         leaf.NotBefore.UTC(),
		NotAfter:          leaf.NotAfter.UTC(),
		FingerprintSHA256: hex.EncodeToString(leafSum[:]),
		ChainLength:       len(certs),
		CertificatePEM:    certPEM.Bytes(),
		CertSHA256:        hex.EncodeToString(certSum[:]),
		PrivateKeyPEM:     keyPEM,
		Expired:           expired,
		NotYetValid:       notYetValid,
		Status:            status,
	}, nil
}

// ValidityStatus reports the certificate validity state at now. The X.509
// validity window is inclusive at both endpoints.
func ValidityStatus(
	notBefore time.Time,
	notAfter time.Time,
	now time.Time,
) (status string, expired bool, notYetValid bool) {
	now = now.UTC()
	if now.Before(notBefore) {
		return CertificateStatusNotYetValid, false, true
	}
	if now.After(notAfter) {
		return CertificateStatusExpired, true, false
	}
	return CertificateStatusValid, false, false
}

func decodeStrictPEM(data []byte, maxBytes int) ([]*pem.Block, error) {
	if len(data) == 0 {
		return nil, errors.New("PEM is empty")
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("PEM is %d bytes, exceeds %d byte limit", len(data), maxBytes)
	}

	rest := data
	blocks := make([]*pem.Block, 0, 2)
	for {
		rest = bytes.TrimLeft(rest, " \t\r\n")
		if len(rest) == 0 {
			break
		}
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return nil, errors.New("contains unexpected non-PEM data")
		}
		block, remaining := pem.Decode(rest)
		if block == nil {
			return nil, errors.New("contains a malformed or truncated PEM block")
		}
		blocks = append(blocks, block)
		if len(blocks) > maxPEMBlocks {
			return nil, fmt.Errorf("contains more than %d PEM blocks", maxPEMBlocks)
		}
		rest = remaining
	}
	if len(blocks) == 0 {
		return nil, errors.New("contains no PEM blocks")
	}
	return blocks, nil
}

func hasEncryptedPEMHeaders(headers map[string]string) bool {
	for key, value := range headers {
		normalizedKey := strings.ToLower(strings.TrimSpace(key))
		if normalizedKey == "dek-info" {
			return true
		}
		if normalizedKey == "proc-type" && strings.Contains(strings.ToUpper(value), "ENCRYPTED") {
			return true
		}
	}
	return false
}

func validateECDSAPrivateKey(key *ecdsa.PrivateKey) error {
	if key.Curve == nil || key.D == nil || key.D.Sign() <= 0 {
		return errors.New("invalid ECDSA private key")
	}
	return nil
}

func parsePrivateKey(block *pem.Block) (crypto.Signer, error) {
	switch block.Type {
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS#8 private key: %v", err)
		}
		if signer, ok := parsed.(crypto.Signer); ok {
			switch key := parsed.(type) {
			case *rsa.PrivateKey:
				if err := key.Validate(); err != nil {
					return nil, fmt.Errorf("invalid RSA private key: %v", err)
				}
			case *ecdsa.PrivateKey:
				if err := validateECDSAPrivateKey(key); err != nil {
					return nil, err
				}
			case ed25519.PrivateKey:
				if len(key) != ed25519.PrivateKeySize {
					return nil, errors.New("invalid Ed25519 private key")
				}
			default:
				return nil, fmt.Errorf("unsupported private key algorithm %T", parsed)
			}
			return signer, nil
		}
		return nil, fmt.Errorf("unsupported private key algorithm %T", parsed)
	case "RSA PRIVATE KEY":
		key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS#1 RSA private key: %v", err)
		}
		if err := key.Validate(); err != nil {
			return nil, fmt.Errorf("invalid RSA private key: %v", err)
		}
		return key, nil
	case "EC PRIVATE KEY":
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse SEC1 EC private key: %v", err)
		}
		if err := validateECDSAPrivateKey(key); err != nil {
			return nil, err
		}
		return key, nil
	case "ENCRYPTED PRIVATE KEY":
		return nil, ErrEncryptedPrivateKey
	default:
		return nil, fmt.Errorf("unsupported private key PEM type %q", block.Type)
	}
}

func matchPublicKeys(signer crypto.Signer, leaf *x509.Certificate) error {
	keyDER, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return fmt.Errorf("%w: encode private key public key: %v", ErrInvalidPrivateKeyPEM, err)
	}
	leafDER, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		return fmt.Errorf("%w: unsupported leaf certificate public key: %v", ErrInvalidCertificatePEM, err)
	}
	if !bytes.Equal(keyDER, leafDER) {
		return fmt.Errorf("%w: %w", ErrInvalidPrivateKeyPEM, ErrKeyCertificateMismatch)
	}
	return nil
}
