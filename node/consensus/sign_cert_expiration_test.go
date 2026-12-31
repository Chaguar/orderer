/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package consensus

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/Chaguar/common/tools/cryptogen"
	"github.com/Chaguar/orderer/common/types"
	"github.com/stretchr/testify/require"
)

// testSignCert returns a PEM-encoded certificate that expires at notAfter.
func testSignCert(t *testing.T, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test signing cert"},
		NotBefore:    notAfter.Add(-24 * time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TestWarnOnExpiringSigningCertificates verifies that a config with one expired, one nearly
// expired and one valid signing certificate produces one warning for each of the first two and
// none for the valid one, naming the affected node in each warning.
func TestWarnOnExpiringSigningCertificates(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	threshold := 7 * 24 * time.Hour

	network := newVerifierTestNetwork(t, cryptogen.ECDSA)
	expiredID := types.NewConsenterIdentity(1)
	soonID := types.NewBatcherIdentity(1, 1)
	validID := types.NewAssemblerIdentity(1)

	nodeConfig := network.
		withSignCert(t, expiredID, testSignCert(t, now.Add(-3*time.Hour))).
		withSignCert(t, soonID, testSignCert(t, now.Add(2*time.Hour))).
		withSignCert(t, validID, testSignCert(t, now.Add(30*24*time.Hour))).
		nodeConfig(t)

	var warnings []string
	warnf := func(format string, args ...interface{}) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	}
	warnOnExpiringSigningCertificates(nodeConfig, threshold, now, warnf)

	require.Len(t, warnings, 2)
	require.Contains(t, warnings[0], "the signing certificate of "+expiredID.String()+" expired 3h ago")
	require.Contains(t, warnings[1], "the signing certificate of "+soonID.String()+" expires in 2h")
}

// TestWarnOnExpiringSigningCertificatesAfterConfigChange verifies that a config change that
// replaces an expired signing certificate with a valid one no longer warns about it.
func TestWarnOnExpiringSigningCertificatesAfterConfigChange(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	threshold := 7 * 24 * time.Hour
	renewedID := types.NewBatcherIdentity(1, 2)

	network := newVerifierTestNetwork(t, cryptogen.ECDSA)
	expiredConfig := network.withSignCert(t, renewedID, testSignCert(t, now.Add(-time.Hour))).nodeConfig(t)

	var warningsBefore []string
	warnOnExpiringSigningCertificates(expiredConfig, threshold, now, func(format string, args ...interface{}) {
		warningsBefore = append(warningsBefore, fmt.Sprintf(format, args...))
	})
	require.Len(t, warningsBefore, 1)
	require.Contains(t, warningsBefore[0], "the signing certificate of "+renewedID.String()+" expired 1h ago")

	renewedConfig := network.withSignCert(t, renewedID, testSignCert(t, now.Add(30*24*time.Hour))).nodeConfig(t)
	var warningsAfter []string
	warnOnExpiringSigningCertificates(renewedConfig, threshold, now, func(format string, args ...interface{}) {
		warningsAfter = append(warningsAfter, fmt.Sprintf(format, args...))
	})
	require.Empty(t, warningsAfter)
}
