package data

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/owndock/owndock/internal/modules/internalregistry/biz"
)

const maximumSigningMaterialBytes = 64 * 1024

type JWTSigner struct {
	privateKey  *rsa.PrivateKey
	certificate string
	keyID       string
	newID       func() (string, error)
}

type tokenAccess struct {
	Type    string   `json:"type"`
	Name    string   `json:"name"`
	Actions []string `json:"actions"`
}

func LoadJWTSigner(certificateFile, privateKeyFile string, newID func() (string, error)) (*JWTSigner, error) {
	if newID == nil {
		return nil, errors.New("registry JWT ID generator is required")
	}
	certificatePEM, err := readSigningFile(certificateFile)
	if err != nil {
		return nil, fmt.Errorf("read registry signing certificate: %w", err)
	}
	privateKeyPEM, err := readSigningFile(privateKeyFile)
	if err != nil {
		return nil, fmt.Errorf("read registry signing private key: %w", err)
	}
	certificateBlock, _ := pem.Decode(certificatePEM)
	if certificateBlock == nil || certificateBlock.Type != "CERTIFICATE" {
		return nil, errors.New("registry signing certificate is not a PEM certificate")
	}
	certificate, err := x509.ParseCertificate(certificateBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse registry signing certificate: %w", err)
	}
	publicKey, ok := certificate.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("registry signing certificate must contain an RSA public key")
	}
	privateBlock, _ := pem.Decode(privateKeyPEM)
	if privateBlock == nil {
		return nil, errors.New("registry signing private key is not PEM")
	}
	privateKey, err := parseRSAPrivateKey(privateBlock.Bytes)
	if err != nil {
		return nil, err
	}
	if privateKey.N.Cmp(publicKey.N) != 0 || privateKey.E != publicKey.E {
		return nil, errors.New("registry signing certificate and private key do not match")
	}
	fingerprint := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	return &JWTSigner{
		privateKey:  privateKey,
		certificate: base64.StdEncoding.EncodeToString(certificate.Raw),
		keyID:       base64.RawURLEncoding.EncodeToString(fingerprint[:]),
		newID:       newID,
	}, nil
}

func readSigningFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maximumSigningMaterialBytes {
		return nil, errors.New("signing material must be a bounded regular file")
	}
	return os.ReadFile(path)
}

func parseRSAPrivateKey(value []byte) (*rsa.PrivateKey, error) {
	if key, err := x509.ParsePKCS1PrivateKey(value); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(value)
	if err != nil {
		return nil, errors.New("registry signing key must be an RSA PKCS#1 or PKCS#8 private key")
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("registry signing key must be RSA")
	}
	return key, nil
}

func (s *JWTSigner) Sign(authorization biz.TokenAuthorization) (string, error) {
	jti, err := s.newID()
	if err != nil {
		return "", err
	}
	header := struct {
		Type        string   `json:"typ"`
		Algorithm   string   `json:"alg"`
		KeyID       string   `json:"kid"`
		Certificate []string `json:"x5c"`
	}{Type: "JWT", Algorithm: "RS256", KeyID: s.keyID, Certificate: []string{s.certificate}}
	claims := struct {
		Issuer    string        `json:"iss"`
		Subject   string        `json:"sub"`
		Audience  string        `json:"aud"`
		ExpiresAt int64         `json:"exp"`
		NotBefore int64         `json:"nbf"`
		IssuedAt  int64         `json:"iat"`
		JWTID     string        `json:"jti"`
		Access    []tokenAccess `json:"access"`
	}{
		Issuer: authorization.Issuer, Subject: authorization.Subject,
		Audience: authorization.Audience, ExpiresAt: authorization.ExpiresAt.Unix(),
		NotBefore: authorization.IssuedAt.Add(-5 * time.Second).Unix(), IssuedAt: authorization.IssuedAt.Unix(),
		JWTID: jti, Access: make([]tokenAccess, len(authorization.Access)),
	}
	for index, access := range authorization.Access {
		claims.Access[index] = tokenAccess{Type: access.Type, Name: access.Name, Actions: append([]string{}, access.Actions...)}
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	unsigned := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := rsa.SignPKCS1v15(rand.Reader, s.privateKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign registry token: %w", err)
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}
