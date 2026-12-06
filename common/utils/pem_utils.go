/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package utils

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func ReadPem(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("failed reading pem file, path is empty")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed reading a pem file from %s, err: %w", path, err)
	}

	return data, nil
}

func WritePEMToFile(path string, pemType string, bytes []byte) error {
	file, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("err: %w, failed creating %s to %s", err, pemType, path)
	}
	defer file.Close()

	err = pem.Encode(file, &pem.Block{Type: pemType, Bytes: bytes})
	if err != nil {
		return fmt.Errorf("err: %w, failed writing %s to %s", err, pemType, path)
	}

	return nil
}

// GetPublicKeyFromCertificate returns the PEM-encoded public key of a PEM-encoded signing certificate. A PEM public
// key is returned as is.
func GetPublicKeyFromCertificate(nodeCert []byte) ([]byte, error) {
	block, _ := pem.Decode(nodeCert)
	if block == nil {
		return nil, errors.New("the signing certificate is not PEM-encoded")
	}

	switch block.Type {
	case "PUBLIC KEY":
		return nodeCert, nil
	case "CERTIFICATE":
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed parsing the signing certificate: %w", err)
		}
		// MarshalPKIXPublicKey accepts every key type x509 parses, so the certificate may use any signature scheme.
		der, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("failed marshaling the public key of the signing certificate: %w", err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
	default:
		return nil, fmt.Errorf("unexpected PEM block %q in the signing certificate", block.Type)
	}
}

func Parsex509Cert(certBytes []byte) (*x509.Certificate, error) {
	pbl, _ := pem.Decode(certBytes)
	if pbl == nil || pbl.Bytes == nil {
		return nil, errors.New("no pem content for cert")
	}
	if pbl.Type != "CERTIFICATE" && pbl.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("unexpected pem type, got a %s", strings.ToLower(pbl.Type))
	}

	cert, err := x509.ParseCertificate(pbl.Bytes)
	return cert, err
}

func PemFilesFromDir(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		if strings.EqualFold(filepath.Ext(e.Name()), ".pem") {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("no .pem files found in directory %s", dir)
	}
	return names, nil
}
