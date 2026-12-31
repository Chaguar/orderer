/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package consensus

import (
	"fmt"
	"strings"
	"time"

	commoncrypto "github.com/Chaguar/common/common/crypto"
	arma_types "github.com/Chaguar/orderer/common/types"
	node_config "github.com/Chaguar/orderer/node/config"
)

// defaultSignCertExpirationWarningThreshold is the default warning threshold for node signing
// certificates, matching DefaultNodeLocalConfig.GeneralConfig.Cluster.CertExpirationWarningThreshold.
const defaultSignCertExpirationWarningThreshold = 7 * 24 * time.Hour

// warnOnExpiringSigningCertificates logs a warning for every consenter, batcher and assembler
// in nodeConfig whose signing certificate has expired or expires within threshold. It never
// rejects a certificate: expired signing certificates are accepted by design, since renewing
// them needs a config update and rejecting them would cut every node off at once.
func warnOnExpiringSigningCertificates(
	nodeConfig *node_config.ConsenterNodeConfig,
	threshold time.Duration,
	now time.Time,
	warnf func(string, ...interface{}),
) {
	if nodeConfig == nil {
		return
	}
	if threshold <= 0 {
		threshold = defaultSignCertExpirationWarningThreshold
	}

	check := func(id arma_types.NodeIdentity, signCert []byte) {
		expiresAt := commoncrypto.ExpiresAt(signCert)
		if expiresAt.IsZero() {
			return
		}
		if !now.Before(expiresAt) {
			warnf("the signing certificate of %s expired %s ago", id, formatSignCertDuration(now.Sub(expiresAt)))
			return
		}
		if timeLeft := expiresAt.Sub(now); timeLeft <= threshold {
			warnf("the signing certificate of %s expires in %s", id, formatSignCertDuration(timeLeft))
		}
	}

	for _, ci := range nodeConfig.Consenters {
		check(arma_types.NewConsenterIdentity(ci.PartyID), ci.SignCert)
	}
	for _, shard := range nodeConfig.Shards {
		for _, bi := range shard.Batchers {
			check(arma_types.NewBatcherIdentity(bi.PartyID, shard.ShardId), bi.SignCert)
		}
	}
	for _, ai := range nodeConfig.Assemblers {
		check(arma_types.NewAssemblerIdentity(ai.PartyID), ai.SignCert)
	}
}

// formatSignCertDuration formats a certificate expiration duration with only its significant
// units, for example "3h", "1h30m" or "45m".
func formatSignCertDuration(d time.Duration) string {
	d = d.Round(time.Second)
	if d < 0 {
		d = -d
	}
	var b strings.Builder
	if hours := d / time.Hour; hours > 0 {
		fmt.Fprintf(&b, "%dh", hours)
		d -= hours * time.Hour
	}
	if minutes := d / time.Minute; minutes > 0 {
		fmt.Fprintf(&b, "%dm", minutes)
		d -= minutes * time.Minute
	}
	if seconds := d / time.Second; seconds > 0 || b.Len() == 0 {
		fmt.Fprintf(&b, "%ds", seconds)
	}
	return b.String()
}
