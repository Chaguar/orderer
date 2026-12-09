/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package arma

import (
	"testing"

	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"
)

func TestWithQuietMSPIdentity(t *testing.T) {
	for _, tc := range []struct {
		name        string
		logSpec     string
		mspIdentity zapcore.Level
		other       zapcore.Level
	}{
		{name: "info", logSpec: "info", mspIdentity: zapcore.ErrorLevel, other: zapcore.InfoLevel},
		{name: "debug", logSpec: "debug", mspIdentity: zapcore.ErrorLevel, other: zapcore.DebugLevel},
		{name: "empty", logSpec: "", mspIdentity: zapcore.ErrorLevel, other: zapcore.InfoLevel},
		{
			name:        "operator sets msp.identity",
			logSpec:     "msp.identity=warn:info",
			mspIdentity: zapcore.WarnLevel,
			other:       zapcore.InfoLevel,
		},
		{name: "operator sets msp", logSpec: "msp=debug:info", mspIdentity: zapcore.ErrorLevel, other: zapcore.InfoLevel},
	} {
		t.Run(tc.name, func(t *testing.T) {
			levels := &flogging.LoggerLevels{}
			require.NoError(t, levels.ActivateSpec(withQuietMSPIdentity(tc.logSpec)))
			require.Equal(t, tc.mspIdentity, levels.Level("msp.identity"))
			require.Equal(t, tc.other, levels.Level("Consensus1"))
		})
	}

	t.Run("invalid spec", func(t *testing.T) {
		levels := &flogging.LoggerLevels{}
		require.Error(t, levels.ActivateSpec(withQuietMSPIdentity("info:bogus")))
	})
}
