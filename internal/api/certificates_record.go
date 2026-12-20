package api

import (
	"time"

	"github.com/0waf/0waf/internal/certificate"
	"github.com/0waf/0waf/internal/store"
)

func applyValidatedCertificate(
	record *store.Certificate,
	validated certificate.Validated,
	ciphertext, nonce []byte,
	key *certificate.MasterKey,
	materialized certificate.Materialized,
) {
	record.CommonName = validated.CommonName
	record.SANsJSON = string(validated.SANsJSON)
	record.Issuer = validated.Issuer
	record.Serial = validated.Serial
	record.NotBefore = validated.NotBefore.UTC().Format(time.RFC3339)
	record.NotAfter = validated.NotAfter.UTC().Format(time.RFC3339)
	record.FingerprintSHA256 = validated.FingerprintSHA256
	record.ChainLength = validated.ChainLength
	record.CertificatePEM = string(validated.CertificatePEM)
	record.CertSHA256 = validated.CertSHA256
	record.PrivateKeyCiphertext = ciphertext
	record.EncryptionNonce = nonce
	record.EncryptionKeyFingerprint = key.Fingerprint()
	record.EncryptionKeyVersion = key.Version()
	record.MaterializedDir = materialized.Dir
	record.CertificatePath = materialized.CertificatePath
	record.KeyPath = materialized.KeyPath
}
