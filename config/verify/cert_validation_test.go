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
	"strings"
	"testing"
	"time"

	"github.com/Chaguar/common/api/msppb"
	"github.com/Chaguar/common/api/ordererpb"
	"github.com/Chaguar/common/common/channelconfig"
	fabmsp "github.com/Chaguar/common/msp"
	"github.com/Chaguar/common/protoutil"
	"github.com/hyperledger/fabric-lib-go/bccsp/factory"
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
		require.Contains(t, err.Error(), "router server TLS certificate validation failed")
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
		require.Contains(t, err.Error(), "router server TLS certificate validation failed")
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
		require.Contains(t, err.Error(), "consenter server TLS certificate validation failed")

		// Should succeed when expiration is ignored
		err = validatePartyCertificates(partyConfig, true)
		require.NoError(t, err)
	})
}

// TestValidatePartyCertificates_TLSKeyUsages checks that a node's server TLS certificate must allow server
// authentication and its client TLS certificate client authentication, and that the client TLS certificate is
// verified like the server one: it must chain to the party's TLS CA and be valid in time.
func TestValidatePartyCertificates_TLSKeyUsages(t *testing.T) {
	now := time.Now()
	tlsCACert, tlsCAKey, tlsCACertPEM := generateTestCAWithKey(t, now.Add(-24*time.Hour), now.Add(365*24*time.Hour))
	otherCACert, otherCAKey, _ := generateTestCAWithKey(t, now.Add(-24*time.Hour), now.Add(365*24*time.Hour))
	signCACert, signCAKey, signCACertPEM := generateTestCAWithKey(t, now.Add(-24*time.Hour), now.Add(365*24*time.Hour))
	signCertPEM := generateTestSigningCert(t, signCACert, signCAKey, now.Add(-24*time.Hour), now.Add(365*24*time.Hour))

	tlsCert := func(eku ...x509.ExtKeyUsage) []byte {
		return generateTestTLSCert(t, tlsCACert, tlsCAKey, now.Add(-24*time.Hour), now.Add(365*24*time.Hour), eku...)
	}
	bothUsagesCert := tlsCert(x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth)
	serverCert := tlsCert(x509.ExtKeyUsageServerAuth)
	clientCert := tlsCert(x509.ExtKeyUsageClientAuth)
	// Expired now, but valid at its NotBefore, when its CA is valid too.
	expiredClientCert := generateTestTLSCert(t, tlsCACert, tlsCAKey, now.Add(-12*time.Hour), now.Add(-1*time.Hour),
		x509.ExtKeyUsageClientAuth)
	otherCAClientCert := generateTestTLSCert(t, otherCACert, otherCAKey, now.Add(-24*time.Hour),
		now.Add(365*24*time.Hour), x509.ExtKeyUsageClientAuth)
	notYetValidClientCert := generateTestTLSCert(t, tlsCACert, tlsCAKey, now.Add(24*time.Hour), now.Add(365*24*time.Hour),
		x509.ExtKeyUsageClientAuth)

	// partyConfig gives the nodes of the given role the given TLS certificates, or every node when role is empty, and
	// the other nodes one TLS certificate with both usages.
	partyConfig := func(role string, serverTLSCert, clientTLSCert []byte) *ordererpb.PartyConfig {
		nodeConfig := func(nodeRole string) *ordererpb.NodeConfig {
			if role == "" || role == nodeRole {
				return &ordererpb.NodeConfig{ServerTlsCert: serverTLSCert, ClientTlsCert: clientTLSCert, SignCert: signCertPEM}
			}
			return &ordererpb.NodeConfig{ServerTlsCert: bothUsagesCert, ClientTlsCert: bothUsagesCert, SignCert: signCertPEM}
		}
		return &ordererpb.PartyConfig{
			TLSCACerts:      [][]byte{tlsCACertPEM},
			CACerts:         [][]byte{signCACertPEM},
			RouterConfig:    &ordererpb.RouterNodeConfig{NodeConfig: nodeConfig("router")},
			AssemblerConfig: &ordererpb.AssemblerNodeConfig{NodeConfig: nodeConfig("assembler")},
			ConsenterConfig: &ordererpb.ConsenterNodeConfig{NodeConfig: nodeConfig("consenter")},
			BatchersConfig:  []*ordererpb.BatcherNodeConfig{{NodeConfig: nodeConfig("batcher")}},
		}
	}

	// A config update after the genesis config is validated with ignoreExpiration: each certificate is verified at its
	// NotBefore, and only a certificate that is not yet valid is rejected for its time.
	for _, tc := range []struct {
		name             string
		role             string
		serverTLSCert    []byte
		clientTLSCert    []byte
		ignoreExpiration bool
		expectedErr      string
	}{
		{name: "one certificate with both usages", serverTLSCert: bothUsagesCert, clientTLSCert: bothUsagesCert},
		{name: "separate server and client certificates", serverTLSCert: serverCert, clientTLSCert: clientCert},
		{
			name: "server certificate without server authentication", role: "router",
			serverTLSCert: clientCert, clientTLSCert: clientCert,
			expectedErr: "router server TLS certificate validation failed",
		},
		{
			name: "client certificate without client authentication", role: "router",
			serverTLSCert: serverCert, clientTLSCert: serverCert,
			expectedErr: "router client TLS certificate validation failed",
		},
		{
			name: "expired client certificate", role: "batcher",
			serverTLSCert: serverCert, clientTLSCert: expiredClientCert,
			expectedErr: "batcher client TLS certificate validation failed",
		},
		{
			name: "expired client certificate in a config update", role: "batcher",
			serverTLSCert: serverCert, clientTLSCert: expiredClientCert, ignoreExpiration: true,
		},
		{
			name: "not yet valid client certificate in a config update", role: "batcher",
			serverTLSCert: serverCert, clientTLSCert: notYetValidClientCert, ignoreExpiration: true,
			expectedErr: "batcher client TLS certificate validation failed",
		},
		{
			name: "client certificate of another CA", role: "consenter",
			serverTLSCert: serverCert, clientTLSCert: otherCAClientCert,
			expectedErr: "consenter client TLS certificate validation failed",
		},
		{
			name: "client certificate that is not a certificate", role: "assembler",
			serverTLSCert: serverCert, clientTLSCert: []byte("invalid"),
			expectedErr: "assembler client TLS certificate validation failed",
		},
		{
			name: "no client certificate", role: "router",
			serverTLSCert: serverCert, clientTLSCert: nil,
			expectedErr: "router client TLS certificate validation failed: certificate is empty",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validatePartyCertificates(partyConfig(tc.role, tc.serverTLSCert, tc.clientTLSCert), tc.ignoreExpiration)
			if tc.expectedErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.expectedErr)
		})
	}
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

func TestValidateKnownCerts_CACertRemoved(t *testing.T) {
	now := time.Now()
	notBefore, notAfter := now.Add(-time.Hour), now.Add(time.Hour)

	for _, scheme := range []struct {
		name   string
		newKey func(t *testing.T) crypto.Signer
	}{
		{name: "ECDSA", newKey: func(t *testing.T) crypto.Signer {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			return key
		}},
		{name: "Ed25519", newKey: func(t *testing.T) crypto.Signer {
			_, key, err := ed25519.GenerateKey(rand.Reader)
			require.NoError(t, err)
			return key
		}},
		{name: "ML-DSA-65", newKey: func(t *testing.T) crypto.Signer {
			key, err := mldsa.GenerateKey(mldsa.MLDSA65())
			require.NoError(t, err)
			return key
		}},
	} {
		t.Run(scheme.name, func(t *testing.T) {
			oldCAKey, newCAKey, intermediateCAKey := scheme.newKey(t), scheme.newKey(t), scheme.newKey(t)
			oldCACert, oldCA := generateTestCAWithSigner(t, oldCAKey, nil, nil, notBefore, notAfter)
			newCACert, newCA := generateTestCAWithSigner(t, newCAKey, nil, nil, notBefore, notAfter)
			// A CA that issued none of the known certs.
			_, otherCA := generateTestCAWithSigner(t, scheme.newKey(t), nil, nil, notBefore, notAfter)
			// The old CA renewed: a new certificate over the same key, valid from before the known certs it issued, so
			// they still chain to it.
			_, renewedOldCA := generateTestCAWithSigner(t, oldCAKey, nil, nil, now.Add(-2*time.Hour), now.Add(2*time.Hour))
			// The old CA renewed, valid only from after it issued the known certs.
			_, lateRenewedOldCA := generateTestCAWithSigner(
				t, oldCAKey, nil, nil, now.Add(-30*time.Second), now.Add(2*time.Hour))
			intermediateCACert, intermediateCA := generateTestCAWithSigner(
				t, intermediateCAKey, oldCACert, oldCAKey, notBefore, notAfter)

			ofOldCA := generateTestSigningCert(t, oldCACert, oldCAKey, notBefore, notAfter)
			expiredOfOldCA := generateTestSigningCert(t, oldCACert, oldCAKey, notBefore, now.Add(-time.Minute))
			ofNewCA := generateTestSigningCert(t, newCACert, newCAKey, notBefore, notAfter)
			ofIntermediateCA := generateTestSigningCert(t, intermediateCACert, intermediateCAKey, notBefore, notAfter)

			roots := func(cas ...[]byte) [][]byte { return cas }
			known := func(certs ...[]byte) [][]byte { return certs }

			tests := []struct {
				name       string
				config     *common.Config
				prev       *common.Config
				wantErrors []string
			}{
				{
					name:       "CA removed: an unchanged orderer org known cert it issued is rejected",
					config:     knownCertsConfigWithCAs(t, roots(newCA), nil, known(ofOldCA, ofNewCA), nil),
					prev:       knownCertsConfigWithCAs(t, roots(oldCA, newCA), nil, known(ofOldCA, ofNewCA), nil),
					wantErrors: []string{"invalid known certificate of MSP OrdererOrgMSP", "certificate signed by unknown authority"},
				},
				{
					name:       "CA removed: an unchanged application org known cert it issued is rejected",
					config:     knownCertsConfigWithCAs(t, roots(newCA), nil, nil, known(ofOldCA)),
					prev:       knownCertsConfigWithCAs(t, roots(oldCA, newCA), nil, nil, known(ofOldCA)),
					wantErrors: []string{"invalid known certificate of MSP AppOrgMSP", "certificate signed by unknown authority"},
				},
				{
					name:       "intermediate CA removed: an unchanged known cert it issued is rejected",
					config:     knownCertsConfigWithCAs(t, roots(oldCA), nil, known(ofIntermediateCA), nil),
					prev:       knownCertsConfigWithCAs(t, roots(oldCA), roots(intermediateCA), known(ofIntermediateCA), nil),
					wantErrors: []string{"invalid known certificate of MSP OrdererOrgMSP", "certificate signed by unknown authority"},
				},
				{
					name:       "CA removed: a known cert it issued, added in the same update, is rejected",
					config:     knownCertsConfigWithCAs(t, roots(newCA), nil, known(ofNewCA, ofOldCA), nil),
					prev:       knownCertsConfigWithCAs(t, roots(oldCA, newCA), nil, known(ofNewCA), nil),
					wantErrors: []string{"invalid known certificate of MSP OrdererOrgMSP", "certificate signed by unknown authority"},
				},
				{
					name:   "CA removed: an unchanged known cert of a remaining CA is accepted",
					config: knownCertsConfigWithCAs(t, roots(newCA), nil, known(ofNewCA), nil),
					prev:   knownCertsConfigWithCAs(t, roots(oldCA, newCA), nil, known(ofNewCA), nil),
				},
				{
					name:   "CA removed: known certs reissued by the remaining CA in the same update are accepted",
					config: knownCertsConfigWithCAs(t, roots(newCA), nil, known(ofNewCA), nil),
					prev:   knownCertsConfigWithCAs(t, roots(oldCA, newCA), nil, known(ofOldCA), nil),
				},
				{
					name:   "CA replaced with the known certs in one update, as an application org may: accepted",
					config: knownCertsConfigWithCAs(t, roots(newCA), nil, nil, known(ofNewCA)),
					prev:   knownCertsConfigWithCAs(t, roots(oldCA), nil, nil, known(ofOldCA)),
				},
				{
					name:   "CA renewed, valid from before the known cert: an unchanged expired known cert is accepted",
					config: knownCertsConfigWithCAs(t, roots(renewedOldCA), nil, known(expiredOfOldCA), nil),
					prev:   knownCertsConfigWithCAs(t, roots(oldCA), nil, known(expiredOfOldCA), nil),
				},
				{
					// The MSP rejects the identity of such a known cert too: it validates it at its NotBefore.
					name:   "CA renewed, valid from after the known cert: an unchanged known cert is rejected",
					config: knownCertsConfigWithCAs(t, roots(lateRenewedOldCA), nil, known(ofOldCA), nil),
					prev:   knownCertsConfigWithCAs(t, roots(oldCA), nil, known(ofOldCA), nil),
					wantErrors: []string{
						"invalid known certificate of MSP OrdererOrgMSP", "verified at its NotBefore", "not yet valid",
					},
				},
				{
					// The previous config holds a known cert that chains to none of its CAs.
					name:   "CA added, none removed: an unchanged known cert is not verified again",
					config: knownCertsConfigWithCAs(t, roots(oldCA, otherCA), nil, known(ofNewCA), nil),
					prev:   knownCertsConfigWithCAs(t, roots(oldCA), nil, known(ofNewCA), nil),
				},
				{
					// The same CA cert in another PEM encoding is not removed.
					name: "CA re-encoded, none removed: an unchanged known cert is not verified again",
					config: knownCertsConfigWithCAs(
						t, roots([]byte(strings.ReplaceAll(string(oldCA), "\n", "\r\n"))), nil, known(ofNewCA), nil),
					prev: knownCertsConfigWithCAs(t, roots(oldCA), nil, known(ofNewCA), nil),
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
		})
	}
}

// TestValidateKnownCerts_CACertReplacedAsMSPValidates checks that when an update replaces the CA certificate that
// issued an unchanged known certificate with another certificate over the same key, validateKnownCerts accepts the
// known certificate exactly when the MSP validates its identity. The MSP validates an identity at its certificate's
// NotBefore, so it rejects one that a renewed CA certificate becomes valid only after, and accepts one whose CA
// certificate expired after it issued it. The known certificate is ML-DSA-signed, which the MSP setup does not verify.
func TestValidateKnownCerts_CACertReplacedAsMSPValidates(t *testing.T) {
	now := time.Now()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	caCert, ca := generateTestCAWithSigner(t, caKey, nil, nil, now.Add(-48*time.Hour), now.Add(48*time.Hour))
	knownCert := generateTestSigningCert(t, caCert, caKey, now.Add(-24*time.Hour), now.Add(24*time.Hour), "client")

	for _, tc := range []struct {
		name      string
		notBefore time.Time // of the replacing CA certificate
		notAfter  time.Time // of the replacing CA certificate
		wantValid bool
	}{
		{
			name:      "renewed, valid from before the known cert",
			notBefore: now.Add(-36 * time.Hour),
			notAfter:  now.Add(96 * time.Hour),
			wantValid: true,
		},
		{
			name:      "renewed, valid from after the known cert",
			notBefore: now.Add(-time.Minute),
			notAfter:  now.Add(96 * time.Hour),
		},
		{
			name:      "expired after it issued the known cert",
			notBefore: now.Add(-48 * time.Hour),
			notAfter:  now.Add(-time.Hour),
			wantValid: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, replacingCA := generateTestCAWithSigner(t, caKey, nil, nil, tc.notBefore, tc.notAfter)

			mspErr := validateIdentityWithMSP(t, replacingCA, knownCert)
			err := validateKnownCerts(
				knownCertsConfigWithCAs(t, [][]byte{replacingCA}, nil, [][]byte{knownCert}, nil),
				knownCertsConfigWithCAs(t, [][]byte{ca}, nil, [][]byte{knownCert}, nil),
			)
			if tc.wantValid {
				require.NoError(t, mspErr)
				require.NoError(t, err)
			} else {
				require.Error(t, mspErr)
				require.Error(t, err)
			}
		})
	}
}

// validateIdentityWithMSP validates the identity of cert, which must have the client OU, through an MSP that trusts
// the root CA rootCA.
func validateIdentityWithMSP(t *testing.T, rootCA, cert []byte) error {
	t.Helper()

	ouIdentifier := func(ou string) *msp.FabricOUIdentifier {
		return &msp.FabricOUIdentifier{OrganizationalUnitIdentifier: ou}
	}
	mspConfig := &msp.MSPConfig{
		Type: int32(fabmsp.FABRIC),
		Config: protoutil.MarshalOrPanic(&msppb.FabricMSPConfig{
			Name:      "OrdererOrgMSP",
			RootCerts: [][]byte{rootCA},
			FabricNodeOus: &msp.FabricNodeOUs{
				Enable:              true,
				ClientOuIdentifier:  ouIdentifier("client"),
				PeerOuIdentifier:    ouIdentifier("peer"),
				AdminOuIdentifier:   ouIdentifier("admin"),
				OrdererOuIdentifier: ouIdentifier("orderer"),
			},
		}),
	}
	orgMSP, err := fabmsp.New(
		&fabmsp.BCCSPNewOpts{NewBaseOpts: fabmsp.NewBaseOpts{Version: fabmsp.MSPv3_0}}, factory.GetDefault())
	require.NoError(t, err)
	require.NoError(t, orgMSP.Setup(mspConfig))

	id, err := orgMSP.DeserializeIdentity(msppb.NewIdentity("OrdererOrgMSP", cert))
	if err != nil {
		return err
	}
	return id.Validate()
}

// knownCertsConfig returns a config with one orderer organization and one application organization,
// whose MSPs trust the given root CA and hold the given known certificates.
func knownCertsConfig(t *testing.T, rootCA []byte, ordererKnownCerts, appKnownCerts [][]byte) *common.Config {
	t.Helper()

	return knownCertsConfigWithCAs(t, [][]byte{rootCA}, nil, ordererKnownCerts, appKnownCerts)
}

// knownCertsConfigWithCAs returns a config with one orderer organization and one application organization,
// whose MSPs trust the given root and intermediate CAs and hold the given known certificates.
func knownCertsConfigWithCAs(
	t *testing.T, rootCAs, intermediateCAs, ordererKnownCerts, appKnownCerts [][]byte,
) *common.Config {
	t.Helper()

	org := func(mspID string, knownCerts [][]byte) map[string]*common.ConfigGroup {
		mspConfig := &msp.MSPConfig{
			Type: int32(fabmsp.FABRIC),
			Config: protoutil.MarshalOrPanic(&msppb.FabricMSPConfig{
				Name:              mspID,
				RootCerts:         rootCAs,
				IntermediateCerts: intermediateCAs,
				KnownCerts:        knownCerts,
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

	cert, certPEM := generateTestCAWithSigner(t, priv, nil, nil, notBefore, notAfter)
	return cert, priv, certPEM
}

// generateTestCAWithSigner returns a CA certificate over key, of any signature scheme, and its PEM encoding. The CA
// is a root, self-signed, when issuer is nil, and otherwise an intermediate that issuer signs with issuerKey.
func generateTestCAWithSigner(
	t *testing.T, key crypto.Signer, issuer *x509.Certificate, issuerKey crypto.Signer, notBefore, notAfter time.Time,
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
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	if issuer == nil {
		issuer, issuerKey = &template, key
	} else {
		template.Subject.CommonName = "Test Intermediate CA"
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, issuer, key.Public(), issuerKey)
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

func generateTestSigningCert(
	t *testing.T, caCert *x509.Certificate, caKey crypto.Signer, notBefore, notAfter time.Time, ous ...string,
) []byte {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return generateTestSigningCertWithKey(t, caCert, caKey, &priv.PublicKey, notBefore, notAfter, ous...)
}

func generateTestSigningCertWithKey(
	t *testing.T, caCert *x509.Certificate, caKey crypto.Signer, pub *ecdsa.PublicKey,
	notBefore, notAfter time.Time, ous ...string,
) []byte {
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization:       []string{"Test Signing"},
			CommonName:         "Test Signing",
			OrganizationalUnit: ous,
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
