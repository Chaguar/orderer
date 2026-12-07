/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package cryptogen

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"os"
	"slices"
	"time"

	"github.com/cockroachdb/errors"
)

// CAParams describes a CA for crypto generation.
// Create a new CA with BuildCA, or load an existing one with LoadCA, then issue certificates with
// SignCertificate. Only BuildCA reads Organization, KeyAlgorithm and the subject fields from Country to PostalCode,
// and LoadCA leaves them empty. SignCertificate takes the subject from SignCert.
type CAParams struct {
	Organization       string
	Name               string
	Country            string
	Province           string
	Locality           string
	OrganizationalUnit string
	StreetAddress      string
	PostalCode         string
	KeyAlgorithm       string

	// These fields are filled by BuildCA and LoadCA.
	Signer   crypto.Signer
	SignCert *x509.Certificate
}

// SignCertParams describes the parameters for the SignCertificate method.
type SignCertParams struct {
	// OrgUnits are appended to the CA's organizational unit in the certificate subject.
	OrgUnits []string
	// AlternateNames are the subject alternative names; each is added as an IP address if it parses as one,
	// and as a DNS name otherwise.
	AlternateNames []string
	KeyUsage       x509.KeyUsage
	ExtKeyUsage    []x509.ExtKeyUsage
	PublicKey      crypto.PublicKey
}

type certParams struct {
	Template   *x509.Certificate
	Parent     *x509.Certificate
	PublicKey  crypto.PublicKey
	PrivateKey any
}

// caFromSpec creates a CA from a node spec, generates, and saves the signing key pair in baseDir/name.
func caFromSpec(baseDir, orgName, namePrefix string, s *NodeSpec) (*CAParams, error) {
	newCA := caParamsFromSpec(orgName, namePrefix+s.CommonName, s)
	err := BuildCA(baseDir, newCA)
	return newCA, err
}

// caParamsFromSpec returns the parameters of the CA named name that the node spec s describes.
func caParamsFromSpec(orgName, name string, s *NodeSpec) *CAParams {
	return &CAParams{
		Organization:       orgName,
		Name:               name,
		Country:            s.Country,
		Province:           s.Province,
		Locality:           s.Locality,
		OrganizationalUnit: s.OrganizationalUnit,
		StreetAddress:      s.StreetAddress,
		PostalCode:         s.PostalCode,
		KeyAlgorithm:       s.PublicKeyAlgorithm,
	}
}

// BuildCA generates a new self-signed CA from the subject fields of ca.
// It saves the private key to baseDir/priv_sk and the certificate to baseDir/<ca.Name>-cert.pem,
// and fills ca.Signer and ca.SignCert.
func BuildCA(baseDir string, ca *CAParams) error {
	err := os.MkdirAll(baseDir, 0o750)
	if err != nil {
		return errors.Wrapf(err, "cannot create directory %s", baseDir)
	}

	priv, err := generatePrivateKey(baseDir, ca.KeyAlgorithm)
	if err != nil {
		return err
	}
	ca.Signer = newSignerFromPrivateKey(priv)

	template := x509Template()
	// this is a CA
	template.IsCA = true
	template.KeyUsage |= x509.KeyUsageDigitalSignature |
		x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign |
		x509.KeyUsageCRLSign
	template.ExtKeyUsage = []x509.ExtKeyUsage{
		x509.ExtKeyUsageClientAuth,
		x509.ExtKeyUsageServerAuth,
	}

	template.Subject = caSubject(ca)
	template.SubjectKeyId, err = computeSKI(priv)
	if err != nil {
		return err
	}

	ca.SignCert, err = genCertificate(baseDir, ca.Name, certParams{
		Template:   &template,
		Parent:     &template,
		PublicKey:  getPublicKey(priv),
		PrivateKey: priv,
	})
	return err
}

// LoadCA loads an existing CA from caDir, which holds its PEM certificate and its PEM PKCS8 private key, as BuildCA
// saves them. The certificates it issues have the same subject as the certificates the CA issued when it was built.
func LoadCA(caDir string) (*CAParams, error) {
	return loadCA(caDir, "")
}

func loadCA(caDir, name string) (*CAParams, error) {
	privateKey, err := loadPrivateKey(caDir)
	if err != nil {
		return nil, err
	}
	cert, err := loadCertificate(caDir)
	if err != nil {
		return nil, err
	}
	return &CAParams{
		Name:     name,
		Signer:   newSignerFromPrivateKey(privateKey),
		SignCert: cert,
	}, nil
}

// SignCertificate issues a certificate for p.PublicKey with the common name name, signed by the CA.
// It saves the certificate to baseDir/<name>-cert.pem and returns it.
func (ca *CAParams) SignCertificate(baseDir, name string, p SignCertParams) (*x509.Certificate, error) {
	template := x509Template()
	template.KeyUsage = p.KeyUsage
	template.ExtKeyUsage = p.ExtKeyUsage

	// The subject is the CA's subject without its organization, with the given name and the extra org units.
	subject := ca.SignCert.Subject
	subject.Organization = nil
	subject.Names = nil
	subject.CommonName = name
	subject.OrganizationalUnit = slices.Concat(subject.OrganizationalUnit, p.OrgUnits)

	template.Subject = subject
	for _, san := range p.AlternateNames {
		// try to parse as an IP address first
		ip := net.ParseIP(san)
		if ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, san)
		}
	}

	return genCertificate(baseDir, name, certParams{
		Template:   &template,
		Parent:     ca.SignCert,
		PublicKey:  p.PublicKey,
		PrivateKey: ca.Signer,
	})
}

// computeSKI compute Subject Key Identifier using RFC 7093, Section 2, Method 4.
func computeSKI(privKey crypto.PrivateKey) ([]byte, error) {
	var raw []byte

	// Marshall the public key
	switch kk := privKey.(type) {
	case *ecdsa.PrivateKey:
		//nolint:errcheck,forcetypeassert // implementation always returns this type.
		ecdhKey, err := kk.Public().(*ecdsa.PublicKey).ECDH()
		if err != nil {
			return nil, fmt.Errorf("private key transition failed: %w", err)
		}
		raw = ecdhKey.Bytes()
	case ed25519.PrivateKey:
		//nolint:errcheck,revive,forcetypeassert // implementation always returns this type.
		raw = kk.Public().(ed25519.PublicKey)
	case *mldsa.PrivateKey:
		raw = kk.PublicKey().Bytes()
	}

	// Hash it
	hash := sha256.Sum256(raw)
	return hash[:], nil
}

// subjectTemplate default template for X509 subject.
func subjectTemplate() pkix.Name {
	return pkix.Name{
		Country:  []string{"US"},
		Locality: []string{"San Francisco"},
		Province: []string{"California"},
	}
}

// caSubject returns the subject of the certificate of the CA that ca describes.
func caSubject(ca *CAParams) pkix.Name {
	subject := subjectTemplateAdditional(ca)
	subject.Organization = []string{ca.Organization}
	subject.CommonName = ca.Name
	return subject
}

// subjectTemplateAdditional additional for X509 subject.
func subjectTemplateAdditional(ca *CAParams) pkix.Name {
	name := subjectTemplate()
	if len(ca.Country) > 0 {
		name.Country = []string{ca.Country}
	}
	if len(ca.Province) > 0 {
		name.Province = []string{ca.Province}
	}
	if len(ca.Locality) > 0 {
		name.Locality = []string{ca.Locality}
	}
	if len(ca.OrganizationalUnit) > 0 {
		name.OrganizationalUnit = []string{ca.OrganizationalUnit}
	}
	if len(ca.StreetAddress) > 0 {
		name.StreetAddress = []string{ca.StreetAddress}
	}
	if len(ca.PostalCode) > 0 {
		name.PostalCode = []string{ca.PostalCode}
	}
	return name
}

// x509Template default template for X509 certificates.
func x509Template() x509.Certificate {
	// generate a serial number
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, _ := rand.Int(rand.Reader, serialNumberLimit)

	// set expiry to around 10 years
	expiry := 3650 * 24 * time.Hour
	// round minute and backdate 5 minutes
	notBefore := time.Now().Round(time.Minute).Add(-5 * time.Minute).UTC()

	// basic template to use
	return x509.Certificate{
		SerialNumber:          serialNumber,
		NotBefore:             notBefore,
		NotAfter:              notBefore.Add(expiry).UTC(),
		BasicConstraintsValid: true,
	}
}

// genCertificate generate a signed X509 certificate using ECDSA.
func genCertificate(baseDir, name string, p certParams) (*x509.Certificate, error) {
	// create the x509 public cert
	certBytes, err := x509.CreateCertificate(rand.Reader, p.Template, p.Parent, p.PublicKey, p.PrivateKey)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create certificate")
	}

	x509Cert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		return nil, errors.Wrap(err, "failed to parse certificate")
	}

	return x509Cert, writePEM(x509FilePath(baseDir, name), CertType, certBytes)
}

// newSignerFromPrivateKey creates a signer from a private key.
func newSignerFromPrivateKey(priv crypto.PrivateKey) crypto.Signer {
	switch kk := priv.(type) {
	case *ecdsa.PrivateKey:
		return &ECDSASigner{
			PrivateKey: kk,
		}
	case ed25519.PrivateKey:
		return &ED25519Signer{
			PrivateKey: kk,
		}
	case *mldsa.PrivateKey:
		return kk
	default:
		panic("unsupported key algorithm")
	}
}
