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
		spec        string
		mspIdentity zapcore.Level
		other       zapcore.Level
	}{
		{
			name:        "info default",
			logSpec:     "info",
			spec:        "msp.identity=error:info",
			mspIdentity: zapcore.ErrorLevel,
			other:       zapcore.InfoLevel,
		},
		{
			name:        "warn default",
			logSpec:     "warn",
			spec:        "msp.identity=error:warn",
			mspIdentity: zapcore.ErrorLevel,
			other:       zapcore.WarnLevel,
		},
		{
			name:        "empty",
			logSpec:     "",
			spec:        "msp.identity=error",
			mspIdentity: zapcore.ErrorLevel,
			other:       zapcore.InfoLevel,
		},
		{
			name:        "term for another logger",
			logSpec:     "Consensus1=debug:info",
			spec:        "msp.identity=error:Consensus1=debug:info",
			mspIdentity: zapcore.ErrorLevel,
			other:       zapcore.DebugLevel,
		},
		{
			name:        "term for the exact name msp only",
			logSpec:     "msp.=debug:info",
			spec:        "msp.identity=error:msp.=debug:info",
			mspIdentity: zapcore.ErrorLevel,
			other:       zapcore.InfoLevel,
		},
		{
			name:        "debug default reaches msp.identity",
			logSpec:     "debug",
			spec:        "debug",
			mspIdentity: zapcore.DebugLevel,
			other:       zapcore.DebugLevel,
		},
		{
			name:        "error default",
			logSpec:     "error",
			spec:        "error",
			mspIdentity: zapcore.ErrorLevel,
			other:       zapcore.ErrorLevel,
		},
		{
			name:        "fatal default stays quieter",
			logSpec:     "fatal",
			spec:        "fatal",
			mspIdentity: zapcore.FatalLevel,
			other:       zapcore.FatalLevel,
		},
		{
			name:        "operator sets msp.identity",
			logSpec:     "msp.identity=warn:info",
			spec:        "msp.identity=warn:info",
			mspIdentity: zapcore.WarnLevel,
			other:       zapcore.InfoLevel,
		},
		{
			name:        "operator sets the exact name msp.identity",
			logSpec:     "msp.identity.=warn:info",
			spec:        "msp.identity.=warn:info",
			mspIdentity: zapcore.WarnLevel,
			other:       zapcore.InfoLevel,
		},
		{
			name:        "operator sets msp",
			logSpec:     "gossip,msp=debug:info",
			spec:        "gossip,msp=debug:info",
			mspIdentity: zapcore.DebugLevel,
			other:       zapcore.InfoLevel,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := withQuietMSPIdentity(tc.logSpec)
			require.NoError(t, err)
			require.Equal(t, tc.spec, spec)

			levels := &flogging.LoggerLevels{}
			require.NoError(t, levels.ActivateSpec(spec))
			require.Equal(t, tc.mspIdentity, levels.Level("msp.identity"))
			require.Equal(t, tc.other, levels.Level("Consensus1"))
		})
	}

	t.Run("invalid spec", func(t *testing.T) {
		_, err := withQuietMSPIdentity("info:bogus")
		require.EqualError(t, err, "invalid logging specification 'info:bogus': bad segment 'bogus'")
	})
}
