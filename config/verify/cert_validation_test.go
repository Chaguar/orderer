/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package verify

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/Chaguar/common/api/msppb"
	"github.com/Chaguar/common/api/ordererpb"
	"github.com/Chaguar/common/common/channelconfig"
	fabmsp "github.com/Chaguar/common/msp"
	"github.com/Chaguar/common/protoutil"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"github.com/stretchr/testify/require"
)

func TestValidatePartyCertificates_TLS(t *testing.T) {
	now := time.Now()
	tlsCACert, tlsCAKey, tlsCACertPEM := generateTestCAWithKey(t, now.Add(-24*time.Hour), now.Add(365*24*time.Hour))
	tlsCertPEM := generateTestTLSCert(t, tlsCACert, tlsCAKey, now.Add(-24*time.Hour), now.Add(365*24*time.Hour))

	signCACert, signCAKey, signCACertPEM := generateTestCAWithKey(t, now.Add(-24*time.Hour), now.Add(365*24*time.Hour))
	signCertPEM := generateTestSigningCert(t, signCACert, signCAKey, now.Add(-24*time.Hour), now.Add(365*24*time.Hour))

	t.Run("Valid party certificates", func(t *testing.T) {
		partyConfig := &ordererpb.PartyConfig{
			TLSCACerts: [][]byte{tlsCACertPEM},
			CACerts:    [][]byte{signCACertPEM},
			RouterConfig: &ordererpb.RouterNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: tlsCertPEM,
					ServerTlsCert: tlsCertPEM,
					SignCert:      signCertPEM,
				},
			},
			AssemblerConfig: &ordererpb.AssemblerNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: tlsCertPEM,
					ServerTlsCert: tlsCertPEM,
					SignCert:      signCertPEM,
				},
			},
			ConsenterConfig: &ordererpb.ConsenterNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: tlsCertPEM,
					ServerTlsCert: tlsCertPEM,
					SignCert:      signCertPEM,
				},
			},
			BatchersConfig: []*ordererpb.BatcherNodeConfig{
				{
					NodeConfig: &ordererpb.NodeConfig{
						ClientTlsCert: tlsCertPEM,
						ServerTlsCert: tlsCertPEM,
						SignCert:      signCertPEM,
					},
				},
			},
		}

		err := validatePartyCertificates(partyConfig, false)
		require.NoError(t, err)
	})

	t.Run("Empty TLS CA certificates", func(t *testing.T) {
		partyConfig := &ordererpb.PartyConfig{
			TLSCACerts: [][]byte{},
		}

		err := validatePartyCertificates(partyConfig, false)
		require.Error(t, err)
		require.Contains(t, err.Error(), "empty TLS CA certificates")
	})

	t.Run("Invalid TLS CA certificate", func(t *testing.T) {
		partyConfig := &ordererpb.PartyConfig{
			TLSCACerts: [][]byte{[]byte("invalid")},
			CACerts:    [][]byte{signCACertPEM},
		}

		err := validatePartyCertificates(partyConfig, false)
		require.Error(t, err)
		require.Contains(t, err.Error(), "invalid TLS CA certificate")
	})

	t.Run("Invalid router TLS certificate", func(t *testing.T) {
		partyConfig := &ordererpb.PartyConfig{
			TLSCACerts: [][]byte{tlsCACertPEM},
			CACerts:    [][]byte{signCACertPEM},
			RouterConfig: &ordererpb.RouterNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: []byte("invalid"),
					ServerTlsCert: []byte("invalid"),
					SignCert:      signCertPEM,
				},
			},
		}

		err := validatePartyCertificates(partyConfig, false)
		require.Error(t, err)
		require.Contains(t, err.Error(), "router TLS certificate validation failed")
	})

	t.Run("TLS certificate not signed by provided CA", func(t *testing.T) {
		_, _, differentTLSCACertPEM := generateTestCAWithKey(t, now.Add(-24*time.Hour), now.Add(365*24*time.Hour))

		partyConfig := &ordererpb.PartyConfig{
			TLSCACerts: [][]byte{differentTLSCACertPEM},
			CACerts:    [][]byte{signCACertPEM},
			RouterConfig: &ordererpb.RouterNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: tlsCertPEM,
					ServerTlsCert: tlsCertPEM,
					SignCert:      signCertPEM,
				},
			},
		}

		err := validatePartyCertificates(partyConfig, false)
		require.Error(t, err)
		require.Contains(t, err.Error(), "router TLS certificate validation failed")
	})

	t.Run("Expired consenter TLS certificate", func(t *testing.T) {
		// expired consenter cert
		expiredConsenterTLSCert := generateTestTLSCert(t, tlsCACert, tlsCAKey, now.Add(-12*time.Hour), now.Add(-1*time.Hour))

		partyConfig := &ordererpb.PartyConfig{
			TLSCACerts: [][]byte{tlsCACertPEM},
			CACerts:    [][]byte{signCACertPEM},
			RouterConfig: &ordererpb.RouterNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: tlsCertPEM,
					ServerTlsCert: tlsCertPEM,
					SignCert:      signCertPEM,
				},
			},
			AssemblerConfig: &ordererpb.AssemblerNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: tlsCertPEM,
					ServerTlsCert: tlsCertPEM,
					SignCert:      signCertPEM,
				},
			},
			ConsenterConfig: &ordererpb.ConsenterNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: expiredConsenterTLSCert,
					ServerTlsCert: expiredConsenterTLSCert,
					SignCert:      signCertPEM,
				},
			},
			BatchersConfig: []*ordererpb.BatcherNodeConfig{
				{
					NodeConfig: &ordererpb.NodeConfig{
						ClientTlsCert: tlsCertPEM,
						ServerTlsCert: tlsCertPEM,
						SignCert:      signCertPEM,
					},
				},
			},
		}

		// Should fail when expiration is enforced
		err := validatePartyCertificates(partyConfig, false)
		require.Error(t, err)
		require.Contains(t, err.Error(), "consenter TLS certificate validation failed")

		// Should succeed when expiration is ignored
		err = validatePartyCertificates(partyConfig, true)
		require.NoError(t, err)
	})
}

func TestValidatePartyCertificates_Signing(t *testing.T) {
	now := time.Now()
	tlsCACert, tlsCAKey, tlsCACertPEM := generateTestCAWithKey(t, now.Add(-24*time.Hour), now.Add(365*24*time.Hour))
	tlsCertPEM := generateTestTLSCert(t, tlsCACert, tlsCAKey, now.Add(-24*time.Hour), now.Add(365*24*time.Hour))

	signCACert, signCAKey, signCACertPEM := generateTestCAWithKey(t, now.Add(-24*time.Hour), now.Add(365*24*time.Hour))
	signCertPEM := generateTestSigningCert(t, signCACert, signCAKey, now.Add(-24*time.Hour), now.Add(365*24*time.Hour))

	t.Run("Empty signing CA certificates", func(t *testing.T) {
		partyConfig := &ordererpb.PartyConfig{
			TLSCACerts: [][]byte{tlsCACertPEM},
			CACerts:    [][]byte{},
		}

		err := validatePartyCertificates(partyConfig, false)
		require.Error(t, err)
		require.Contains(t, err.Error(), "empty signing CA certificates")
	})

	t.Run("Invalid signing CA certificate", func(t *testing.T) {
		partyConfig := &ordererpb.PartyConfig{
			TLSCACerts: [][]byte{tlsCACertPEM},
			CACerts:    [][]byte{[]byte("invalid")},
		}

		err := validatePartyCertificates(partyConfig, false)
		require.Error(t, err)
		require.Contains(t, err.Error(), "invalid CA certificate")
	})

	t.Run("Invalid consenter signing certificate", func(t *testing.T) {
		partyConfig := &ordererpb.PartyConfig{
			TLSCACerts: [][]byte{tlsCACertPEM},
			CACerts:    [][]byte{signCACertPEM},
			RouterConfig: &ordererpb.RouterNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: tlsCertPEM,
					ServerTlsCert: tlsCertPEM,
					SignCert:      signCertPEM,
				},
			},
			AssemblerConfig: &ordererpb.AssemblerNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: tlsCertPEM,
					ServerTlsCert: tlsCertPEM,
					SignCert:      signCertPEM,
				},
			},
			ConsenterConfig: &ordererpb.ConsenterNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: tlsCertPEM,
					ServerTlsCert: tlsCertPEM,
					SignCert:      []byte("invalid"),
				},
			},
		}

		err := validatePartyCertificates(partyConfig, false)
		require.Error(t, err)
		require.Contains(t, err.Error(), "consenter signing certificate validation failed")
	})

	t.Run("Signing certificate not signed by provided CA", func(t *testing.T) {
		_, _, differentSignCACertPEM := generateTestCAWithKey(t, now.Add(-24*time.Hour), now.Add(365*24*time.Hour))

		partyConfig := &ordererpb.PartyConfig{
			TLSCACerts: [][]byte{tlsCACertPEM},
			CACerts:    [][]byte{differentSignCACertPEM}, // Different CA
			RouterConfig: &ordererpb.RouterNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: tlsCertPEM,
					ServerTlsCert: tlsCertPEM,
					SignCert:      signCertPEM,
				},
			},
			AssemblerConfig: &ordererpb.AssemblerNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: tlsCertPEM,
					ServerTlsCert: tlsCertPEM,
					SignCert:      signCertPEM,
				},
			},
			ConsenterConfig: &ordererpb.ConsenterNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: tlsCertPEM,
					ServerTlsCert: tlsCertPEM,
					SignCert:      signCertPEM, // Signed by different CA
				},
			},
		}

		// every node's signing cert comes from the different CA, so the first one
		// validated, the router's, is the one reported
		err := validatePartyCertificates(partyConfig, false)
		require.Error(t, err)
		require.Contains(t, err.Error(), "router signing certificate validation failed")
	})

	t.Run("Expired consenter signing certificate", func(t *testing.T) {
		expiredSignCert := generateTestSigningCert(t, signCACert, signCAKey, now.Add(-12*time.Hour), now.Add(-1*time.Hour))

		partyConfig := &ordererpb.PartyConfig{
			TLSCACerts: [][]byte{tlsCACertPEM},
			CACerts:    [][]byte{signCACertPEM},
			RouterConfig: &ordererpb.RouterNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: tlsCertPEM,
					ServerTlsCert: tlsCertPEM,
					SignCert:      signCertPEM,
				},
			},
			AssemblerConfig: &ordererpb.AssemblerNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: tlsCertPEM,
					ServerTlsCert: tlsCertPEM,
					SignCert:      signCertPEM,
				},
			},
			ConsenterConfig: &ordererpb.ConsenterNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: tlsCertPEM,
					ServerTlsCert: tlsCertPEM,
					SignCert:      expiredSignCert,
				},
			},
			BatchersConfig: []*ordererpb.BatcherNodeConfig{
				{
					NodeConfig: &ordererpb.NodeConfig{
						ClientTlsCert: tlsCertPEM,
						ServerTlsCert: tlsCertPEM,
						SignCert:      signCertPEM,
					},
				},
			},
		}

		// Should fail when expiration is enforced
		err := validatePartyCertificates(partyConfig, false)
		require.Error(t, err)
		require.Contains(t, err.Error(), "consenter signing certificate validation failed")

		// Should succeed when expiration is ignored
		err = validatePartyCertificates(partyConfig, true)
		require.NoError(t, err)
	})
	t.Run("Invalid batcher signing certificate", func(t *testing.T) {
		partyConfig := &ordererpb.PartyConfig{
			TLSCACerts: [][]byte{tlsCACertPEM},
			CACerts:    [][]byte{signCACertPEM},
			RouterConfig: &ordererpb.RouterNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: tlsCertPEM,
					ServerTlsCert: tlsCertPEM,
					SignCert:      signCertPEM,
				},
			},
			AssemblerConfig: &ordererpb.AssemblerNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: tlsCertPEM,
					ServerTlsCert: tlsCertPEM,
					SignCert:      signCertPEM,
				},
			},
			ConsenterConfig: &ordererpb.ConsenterNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: tlsCertPEM,
					ServerTlsCert: tlsCertPEM,
					SignCert:      signCertPEM,
				},
			},
			BatchersConfig: []*ordererpb.BatcherNodeConfig{
				{
					NodeConfig: &ordererpb.NodeConfig{
						ClientTlsCert: tlsCertPEM,
						ServerTlsCert: tlsCertPEM,
						SignCert:      []byte("invalid"),
					},
				},
			},
		}

		err := validatePartyCertificates(partyConfig, false)
		require.Error(t, err)
		require.Contains(t, err.Error(), "batcher signing certificate validation failed")
	})

	t.Run("Expired batcher signing certificate", func(t *testing.T) {
		expiredSignCert := generateTestSigningCert(t, signCACert, signCAKey, now.Add(-12*time.Hour), now.Add(-1*time.Hour))

		partyConfig := &ordererpb.PartyConfig{
			TLSCACerts: [][]byte{tlsCACertPEM},
			CACerts:    [][]byte{signCACertPEM},
			RouterConfig: &ordererpb.RouterNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: tlsCertPEM,
					ServerTlsCert: tlsCertPEM,
					SignCert:      signCertPEM,
				},
			},
			AssemblerConfig: &ordererpb.AssemblerNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: tlsCertPEM,
					ServerTlsCert: tlsCertPEM,
					SignCert:      signCertPEM,
				},
			},
			ConsenterConfig: &ordererpb.ConsenterNodeConfig{
				NodeConfig: &ordererpb.NodeConfig{
					ClientTlsCert: tlsCertPEM,
					ServerTlsCert: tlsCertPEM,
					SignCert:      signCertPEM,
				},
			},
			BatchersConfig: []*ordererpb.BatcherNodeConfig{
				{
					NodeConfig: &ordererpb.NodeConfig{
						ClientTlsCert: tlsCertPEM,
						ServerTlsCert: tlsCertPEM,
						SignCert:      expiredSignCert,
					},
				},
			},
		}

		// Should fail when expiration is enforced
		err := validatePartyCertificates(partyConfig, false)
		require.Error(t, err)

		// Should succeed when expiration is ignored
		err = validatePartyCertificates(partyConfig, true)
		require.NoError(t, err)
	})
}

func TestVerifyCert_IgnoreExpiration(t *testing.T) {
	now := time.Now()
	ca, caKey, caPEM := generateTestCAWithKey(t, now.Add(-24*time.Hour), now.Add(365*24*time.Hour))
	_, _, otherCAPEM := generateTestCAWithKey(t, now.Add(-24*time.Hour), now.Add(365*24*time.Hour))

	trusted := x509.NewCertPool()
	require.True(t, trusted.AppendCertsFromPEM(caPEM))
	untrusted := x509.NewCertPool()
	require.True(t, untrusted.AppendCertsFromPEM(otherCAPEM))

	opts := x509.VerifyOptions{
		Roots: trusted,
		KeyUsages: []x509.ExtKeyUsage{
			x509.ExtKeyUsageClientAuth,
			x509.ExtKeyUsageServerAuth,
		},
	}
	untrustedOpts := opts
	untrustedOpts.Roots = untrusted

	expiredCert := generateTestTLSCert(t, ca, caKey, now.Add(-12*time.Hour), now.Add(-1*time.Hour))

	t.Run("Expired TLS certificate", func(t *testing.T) {
		err := verifyCert(expiredCert, opts, true)
		require.NoError(t, err)
	})

	t.Run("TLS certificate with untrusted CA", func(t *testing.T) {
		err := verifyCert(expiredCert, untrustedOpts, true)
		require.Error(t, err)
		require.Contains(t, err.Error(), "verifying certificate with serial number")
	})

	t.Run("Invalid TLS key usage", func(t *testing.T) {
		cert := generateTestTLSCert(t, ca, caKey, now.Add(-12*time.Hour), now.Add(-1*time.Hour), x509.ExtKeyUsageEmailProtection)
		err := verifyCert(cert, opts, true)
		require.Error(t, err)
		require.Contains(t, err.Error(), "verifying certificate with serial number")
	})

	t.Run("Not yet valid TLS certificate", func(t *testing.T) {
		cert := generateTestTLSCert(t, ca, caKey, now.Add(24*time.Hour), now.Add(365*24*time.Hour))
		err := verifyCert(cert, opts, true)
		require.Error(t, err)
		require.Contains(t, err.Error(), "not yet valid")
	})
}

func TestValidateUniqueSigningCerts(t *testing.T) {
	now := time.Now()
	signCACert, signCAKey, _ := generateTestCAWithKey(t, now.Add(-24*time.Hour), now.Add(365*24*time.Hour))
	newSignCert := func() []byte {
		return generateTestSigningCert(t, signCACert, signCAKey, now.Add(-24*time.Hour), now.Add(365*24*time.Hour))
	}

	newParty := func(partyID uint32) *ordererpb.PartyConfig {
		return &ordererpb.PartyConfig{
			PartyID:         partyID,
			RouterConfig:    &ordererpb.RouterNodeConfig{NodeConfig: &ordererpb.NodeConfig{SignCert: newSignCert()}},
			AssemblerConfig: &ordererpb.AssemblerNodeConfig{NodeConfig: &ordererpb.NodeConfig{SignCert: newSignCert()}},
			ConsenterConfig: &ordererpb.ConsenterNodeConfig{NodeConfig: &ordererpb.NodeConfig{SignCert: newSignCert()}},
			BatchersConfig: []*ordererpb.BatcherNodeConfig{
				{NodeConfig: &ordererpb.NodeConfig{SignCert: newSignCert()}, ShardId: 1},
				{NodeConfig: &ordererpb.NodeConfig{SignCert: newSignCert()}, ShardId: 2},
			},
		}
	}

	t.Run("unique certs", func(t *testing.T) {
		require.NoError(t, validateUniqueSigningCerts([]*ordererpb.PartyConfig{newParty(1), newParty(2)}))
	})

	t.Run("duplicate cert within party", func(t *testing.T) {
		party := newParty(1)
		party.AssemblerConfig.NodeConfig.SignCert = party.RouterConfig.NodeConfig.SignCert

		err := validateUniqueSigningCerts([]*ordererpb.PartyConfig{party, newParty(2)})
		require.EqualError(t, err, "router of party 1 and assembler of party 1 share the same signing key")
	})

	t.Run("duplicate cert across batchers", func(t *testing.T) {
		party := newParty(1)
		party.BatchersConfig[1].NodeConfig.SignCert = party.BatchersConfig[0].NodeConfig.SignCert

		err := validateUniqueSigningCerts([]*ordererpb.PartyConfig{party})
		require.EqualError(t, err, "batcher of party 1 in shard 1 and batcher of party 1 in shard 2 share the same signing key")
	})

	t.Run("duplicate cert across parties", func(t *testing.T) {
		party1 := newParty(1)
		party2 := newParty(2)
		party2.BatchersConfig[0].NodeConfig.SignCert = party1.ConsenterConfig.NodeConfig.SignCert

		err := validateUniqueSigningCerts([]*ordererpb.PartyConfig{party1, party2})
		require.EqualError(t, err, "consenter of party 1 and batcher of party 2 in shard 1 share the same signing key")
	})

	t.Run("duplicate cert with different PEM encoding", func(t *testing.T) {
		party := newParty(1)
		party.AssemblerConfig.NodeConfig.SignCert = append([]byte("\n"), party.RouterConfig.NodeConfig.SignCert...)

		err := validateUniqueSigningCerts([]*ordererpb.PartyConfig{party})
		require.EqualError(t, err, "router of party 1 and assembler of party 1 share the same signing key")
	})

	t.Run("different certs with the same key", func(t *testing.T) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		assemblerCertPEM := generateTestSigningCertWithKey(t, signCACert, signCAKey, &priv.PublicKey, now.Add(-24*time.Hour), now.Add(365*24*time.Hour))
		consenterCertPEM := generateTestSigningCertWithKey(t, signCACert, signCAKey, &priv.PublicKey, now.Add(-24*time.Hour), now.Add(365*24*time.Hour))

		assemblerCert, err := parseCertificateFromBytes(assemblerCertPEM)
		require.NoError(t, err)
		consenterCert, err := parseCertificateFromBytes(consenterCertPEM)
		require.NoError(t, err)
		require.NotEqual(t, assemblerCert.Raw, consenterCert.Raw)
		require.Equal(t, assemblerCert.RawSubjectPublicKeyInfo, consenterCert.RawSubjectPublicKeyInfo)

		party := newParty(1)
		party.AssemblerConfig.NodeConfig.SignCert = assemblerCertPEM
		party.ConsenterConfig.NodeConfig.SignCert = consenterCertPEM

		err = validateUniqueSigningCerts([]*ordererpb.PartyConfig{party})
		require.EqualError(t, err, "assembler of party 1 and consenter of party 1 share the same signing key")
	})
}

func TestValidateKnownCerts(t *testing.T) {
	now := time.Now()
	caCert, caKey, caPEM := generateTestCAWithKey(t, now.Add(-time.Hour), now.Add(time.Hour))
	otherCACert, otherCAKey, _ := generateTestCAWithKey(t, now.Add(-time.Hour), now.Add(time.Hour))
	valid := generateTestSigningCert(t, caCert, caKey, now.Add(-time.Hour), now.Add(time.Hour))
	expired := generateTestSigningCert(t, caCert, caKey, now.Add(-time.Hour), now.Add(-time.Minute))
	notYetValid := generateTestSigningCert(t, caCert, caKey, now.Add(time.Minute), now.Add(time.Hour))
	unknownCA := generateTestSigningCert(t, otherCACert, otherCAKey, now.Add(-time.Hour), now.Add(time.Hour))

	tests := []struct {
		name       string
		config     *common.Config
		prev       *common.Config
		wantErrors []string
	}{
		{
			name:   "valid known certs",
			config: knownCertsConfig(t, caPEM, [][]byte{valid}, [][]byte{valid}),
		},
		{
			name:       "expired orderer organization known cert",
			config:     knownCertsConfig(t, caPEM, [][]byte{valid, expired}, [][]byte{valid}),
			wantErrors: []string{"invalid known certificate of MSP OrdererOrgMSP", "has expired or is not yet valid"},
		},
		{
			name:       "not yet valid application organization known cert",
			config:     knownCertsConfig(t, caPEM, [][]byte{valid}, [][]byte{notYetValid}),
			wantErrors: []string{"invalid known certificate of MSP AppOrgMSP", "has expired or is not yet valid"},
		},
		{
			name:       "known cert not issued by the MSP CA",
			config:     knownCertsConfig(t, caPEM, [][]byte{unknownCA}, nil),
			wantErrors: []string{"invalid known certificate of MSP OrdererOrgMSP", "certificate signed by unknown authority"},
		},
		{
			name:       "invalid known cert",
			config:     knownCertsConfig(t, caPEM, [][]byte{[]byte("not a certificate")}, nil),
			wantErrors: []string{"invalid known certificate of MSP OrdererOrgMSP", "no PEM data found in certificate"},
		},
		{
			name:   "unchanged expired known cert",
			config: knownCertsConfig(t, caPEM, [][]byte{expired, valid}, nil),
			prev:   knownCertsConfig(t, caPEM, [][]byte{expired}, nil),
		},
		{
			name:       "expired known cert added to another MSP",
			config:     knownCertsConfig(t, caPEM, [][]byte{expired}, [][]byte{expired}),
			prev:       knownCertsConfig(t, caPEM, [][]byte{expired}, nil),
			wantErrors: []string{"invalid known certificate of MSP AppOrgMSP", "has expired or is not yet valid"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateKnownCerts(tc.config, tc.prev)
			if len(tc.wantErrors) == 0 {
				require.NoError(t, err)
				return
			}

			for _, expected := range tc.wantErrors {
				require.ErrorContains(t, err, expected)
			}
		})
	}
}

func TestValidateKnownCerts_CACertsChanged(t *testing.T) {
	now := time.Now()
	_, _, otherCAPEM := generateTestCAWithKey(t, now.Add(-time.Hour), now.Add(time.Hour))

	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	for _, scheme := range []struct {
		name  string
		caKey crypto.Signer
	}{
		{name: "ECDSA", caKey: ecdsaKey},
		{name: "Ed25519", caKey: ed25519Key},
		{name: "ML-DSA-65", caKey: mldsaKey},
	} {
		t.Run(scheme.name, func(t *testing.T) {
			caCert, caPEM := generateTestCAWithSigner(t, scheme.caKey, now.Add(-time.Hour), now.Add(time.Hour))
			// The CA renewed: a new certificate over the same key, so the known certificates it issued still chain to it.
			_, renewedCAPEM := generateTestCAWithSigner(t, scheme.caKey, now.Add(-2*time.Hour), now.Add(2*time.Hour))
			valid := generateTestSigningCert(t, caCert, scheme.caKey, now.Add(-time.Hour), now.Add(time.Hour))
			expired := generateTestSigningCert(t, caCert, scheme.caKey, now.Add(-time.Hour), now.Add(-time.Minute))

			t.Run("CA replaced: an unchanged known cert that does not chain to the new CA is rejected", func(t *testing.T) {
				err := validateKnownCerts(
					knownCertsConfig(t, otherCAPEM, [][]byte{valid}, nil),
					knownCertsConfig(t, caPEM, [][]byte{valid}, nil),
				)
				require.ErrorContains(t, err, "invalid known certificate of MSP OrdererOrgMSP")
				require.ErrorContains(t, err, "certificate signed by unknown authority")
			})

			t.Run("CA renewed: an unchanged expired known cert is accepted", func(t *testing.T) {
				err := validateKnownCerts(
					knownCertsConfig(t, renewedCAPEM, [][]byte{expired}, nil),
					knownCertsConfig(t, caPEM, [][]byte{expired}, nil),
				)
				require.NoError(t, err)
			})

			t.Run("CA unchanged: an unchanged known cert is not verified again", func(t *testing.T) {
				err := validateKnownCerts(
					knownCertsConfig(t, otherCAPEM, [][]byte{valid}, nil),
					knownCertsConfig(t, otherCAPEM, [][]byte{valid}, nil),
				)
				require.NoError(t, err)
			})
		})
	}
}

// knownCertsConfig returns a config with one orderer organization and one application organization,
// whose MSPs trust the given root CA and hold the given known certificates.
func knownCertsConfig(t *testing.T, rootCA []byte, ordererKnownCerts, appKnownCerts [][]byte) *common.Config {
	t.Helper()

	org := func(mspID string, knownCerts [][]byte) map[string]*common.ConfigGroup {
		mspConfig := &msp.MSPConfig{
			Type: int32(fabmsp.FABRIC),
			Config: protoutil.MarshalOrPanic(&msppb.FabricMSPConfig{
				Name:       mspID,
				RootCerts:  [][]byte{rootCA},
				KnownCerts: knownCerts,
			}),
		}

		return map[string]*common.ConfigGroup{
			mspID: {Values: map[string]*common.ConfigValue{
				channelconfig.MSPKey: {Value: protoutil.MarshalOrPanic(mspConfig)},
			}},
		}
	}

	return &common.Config{
		ChannelGroup: &common.ConfigGroup{
			Groups: map[string]*common.ConfigGroup{
				channelconfig.OrdererGroupKey:     {Groups: org("OrdererOrgMSP", ordererKnownCerts)},
				channelconfig.ApplicationGroupKey: {Groups: org("AppOrgMSP", appKnownCerts)},
			},
		},
	}
}

func generateTestCAWithKey(t *testing.T, notBefore, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	cert, certPEM := generateTestCAWithSigner(t, priv, notBefore, notAfter)
	return cert, priv, certPEM
}

// generateTestCAWithSigner returns a self-signed CA certificate over key, of any signature scheme, and its PEM
// encoding.
func generateTestCAWithSigner(
	t *testing.T, key crypto.Signer, notBefore, notAfter time.Time,
) (*x509.Certificate, []byte) {
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"Test CA"},
			CommonName:   "Test CA",
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, key.Public(), key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
}

func generateTestTLSCert(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, notBefore, notAfter time.Time, eku ...x509.ExtKeyUsage) []byte {
	if len(eku) == 0 {
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"Test TLS"},
			CommonName:   "Test TLS",
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           eku,
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, caCert, &priv.PublicKey, caKey)
	require.NoError(t, err)

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
}

func generateTestSigningCert(t *testing.T, caCert *x509.Certificate, caKey crypto.Signer, notBefore, notAfter time.Time) []byte {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return generateTestSigningCertWithKey(t, caCert, caKey, &priv.PublicKey, notBefore, notAfter)
}

func generateTestSigningCertWithKey(t *testing.T, caCert *x509.Certificate, caKey crypto.Signer, pub *ecdsa.PublicKey, notBefore, notAfter time.Time) []byte {
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"Test Signing"},
			CommonName:   "Test Signing",
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, caCert, pub, caKey)
	require.NoError(t, err)

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
}
