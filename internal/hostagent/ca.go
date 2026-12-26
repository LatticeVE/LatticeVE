package hostagent

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
)

const (
	maxCSRBytes         = 64 * 1024
	certificateLifetime = 90 * 24 * time.Hour
)

type CertificateAuthority struct {
	certificate *x509.Certificate
	signer      crypto.Signer
}

type IssuedCertificate struct {
	PEM         []byte
	Fingerprint [32]byte
	Serial      string
	NotAfter    time.Time
}

func GenerateCertificateAuthority() ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	now := time.Now().UTC()
	publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	keyID := sha256.Sum256(publicDER)
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "LatticeVE Host Agent CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          append([]byte(nil), keyID[:20]...),
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	privateKeyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privateKeyDER})
	return certificatePEM, privateKeyPEM, nil
}

func CreateCertificateAuthorityFiles(directory string) (string, string, error) {
	certificateFile := filepath.Join(directory, "host-agent-ca.crt")
	keyFile := filepath.Join(directory, "host-agent-ca.key")
	if err := requireAbsent(certificateFile, keyFile); err != nil {
		return "", "", err
	}
	certificatePEM, keyPEM, err := GenerateCertificateAuthority()
	if err != nil {
		return "", "", err
	}
	if err := writeCredentialPair(certificateFile, certificatePEM, keyFile, keyPEM); err != nil {
		return "", "", err
	}
	return certificateFile, keyFile, nil
}

func LoadCertificateAuthority(certFile, keyFile string) (*CertificateAuthority, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, errors.New("invalid host-agent CA certificate/key pair")
	}
	if len(pair.Certificate) == 0 {
		return nil, errors.New("host-agent CA certificate is empty")
	}
	certificate, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || !certificate.IsCA || certificate.KeyUsage&x509.KeyUsageCertSign == 0 || time.Now().Before(certificate.NotBefore) || time.Now().After(certificate.NotAfter) {
		return nil, errors.New("host-agent CA must be a currently valid CA certificate with certificate-signing usage")
	}
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("host-agent CA key cannot sign certificates")
	}
	certPublic, err := x509.MarshalPKIXPublicKey(certificate.PublicKey)
	if err != nil {
		return nil, err
	}
	keyPublic, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !equalBytes(certPublic, keyPublic) {
		return nil, errors.New("host-agent CA certificate and private key do not match")
	}
	return &CertificateAuthority{certificate: certificate, signer: signer}, nil
}

func (ca *CertificateAuthority) Issue(hostID string, csrPEM []byte) (IssuedCertificate, error) {
	if ca == nil || ca.certificate == nil || ca.signer == nil {
		return IssuedCertificate{}, errors.New("host-agent CA is not configured")
	}
	if !validUUID(hostID) || len(csrPEM) == 0 || len(csrPEM) > maxCSRBytes {
		return IssuedCertificate{}, errors.New("invalid host ID or CSR size")
	}
	block, rest := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(strings.TrimSpace(string(rest))) != 0 {
		return IssuedCertificate{}, errors.New("CSR must be one PEM-encoded certificate request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return IssuedCertificate{}, errors.New("CSR signature is invalid")
	}
	if err := validatePublicKey(csr.PublicKey); err != nil {
		return IssuedCertificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return IssuedCertificate{}, err
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	now := time.Now().UTC()
	notBefore := now.Add(-5 * time.Minute)
	if notBefore.Before(ca.certificate.NotBefore) {
		notBefore = ca.certificate.NotBefore
	}
	notAfter := now.Add(certificateLifetime)
	if notAfter.After(ca.certificate.NotAfter) {
		notAfter = ca.certificate.NotAfter
	}
	if !notAfter.After(now) {
		return IssuedCertificate{}, errors.New("host-agent CA expires too soon to issue a client certificate")
	}
	identity, _ := url.Parse("spiffe://latticeve/host/" + hostID)
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "latticeve-host-" + hostID},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		URIs:                  []*url.URL{identity},
	}
	if _, ok := csr.PublicKey.(*rsa.PublicKey); ok {
		template.KeyUsage |= x509.KeyUsageKeyEncipherment
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.certificate, csr.PublicKey, ca.signer)
	if err != nil {
		return IssuedCertificate{}, fmt.Errorf("sign host certificate: %w", err)
	}
	fingerprint := sha256.Sum256(der)
	return IssuedCertificate{PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), Fingerprint: fingerprint, Serial: serial.Text(16), NotAfter: template.NotAfter}, nil
}

func FingerprintString(fingerprint [32]byte) string { return hex.EncodeToString(fingerprint[:]) }

func (ca *CertificateAuthority) CertificateFingerprint() ([32]byte, error) {
	if ca == nil || ca.certificate == nil {
		return [32]byte{}, errors.New("host-agent CA is not configured")
	}
	return sha256.Sum256(ca.certificate.Raw), nil
}

func (ca *CertificateAuthority) CertificatePEM() []byte {
	if ca == nil || ca.certificate == nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.certificate.Raw})
}

func (ca *CertificateAuthority) NotAfter() time.Time {
	if ca == nil || ca.certificate == nil {
		return time.Time{}
	}
	return ca.certificate.NotAfter
}

func HostIDFromCertificate(certificate *x509.Certificate) (string, error) {
	if certificate == nil || len(certificate.URIs) != 1 {
		return "", errors.New("host certificate must contain exactly one URI identity")
	}
	identity := certificate.URIs[0]
	if identity.Scheme != "spiffe" || identity.Host != "latticeve" || identity.User != nil || identity.RawQuery != "" || identity.Fragment != "" || identity.RawPath != "" || identity.Path == "" {
		return "", errors.New("host certificate URI identity is invalid")
	}
	const prefix = "/host/"
	if !strings.HasPrefix(identity.Path, prefix) {
		return "", errors.New("host certificate URI identity is invalid")
	}
	hostID := strings.TrimPrefix(identity.Path, prefix)
	if strings.Contains(hostID, "/") || !validUUID(hostID) {
		return "", errors.New("host certificate URI identity is invalid")
	}
	return hostID, nil
}

func (ca *CertificateAuthority) CertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	if ca != nil && ca.certificate != nil {
		pool.AddCert(ca.certificate)
	}
	return pool
}

func validatePublicKey(key any) error {
	switch public := key.(type) {
	case *rsa.PublicKey:
		if public.N.BitLen() < 2048 {
			return errors.New("CSR RSA key must be at least 2048 bits")
		}
	case *ecdsa.PublicKey:
		if public.Curve.Params().BitSize < 256 {
			return errors.New("CSR elliptic-curve key must be at least 256 bits")
		}
	case ed25519.PublicKey:
		return nil
	default:
		return errors.New("CSR key type is not supported")
	}
	return nil
}

func validUUID(value string) bool {
	return catalog.ValidUUID(value)
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var different byte
	for i := range a {
		different |= a[i] ^ b[i]
	}
	return different == 0
}
