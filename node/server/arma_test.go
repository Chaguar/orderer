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

func TestWithQuietLoggers(t *testing.T) {
	for _, tc := range []struct {
		name        string
		quiet       []quietLogger // nil quiets both loggers, as the consenter and the batcher do
		logSpec     string
		spec        string
		mspIdentity zapcore.Level
		grpc        zapcore.Level
		other       zapcore.Level
	}{
		{
			name:        "info default",
			logSpec:     "info",
			spec:        "grpc=error:msp.identity=error:info",
			mspIdentity: zapcore.ErrorLevel,
			grpc:        zapcore.ErrorLevel,
			other:       zapcore.InfoLevel,
		},
		{
			name:        "warn default",
			logSpec:     "warn",
			spec:        "grpc=error:msp.identity=error:warn",
			mspIdentity: zapcore.ErrorLevel,
			grpc:        zapcore.ErrorLevel,
			other:       zapcore.WarnLevel,
		},
		{
			name:        "empty",
			logSpec:     "",
			spec:        "grpc=error:msp.identity=error",
			mspIdentity: zapcore.ErrorLevel,
			grpc:        zapcore.ErrorLevel,
			other:       zapcore.InfoLevel,
		},
		{
			name:        "term for another logger",
			logSpec:     "Consensus1=debug:info",
			spec:        "grpc=error:msp.identity=error:Consensus1=debug:info",
			mspIdentity: zapcore.ErrorLevel,
			grpc:        zapcore.ErrorLevel,
			other:       zapcore.DebugLevel,
		},
		{
			name:        "term for the exact name msp only",
			logSpec:     "msp.=debug:info",
			spec:        "grpc=error:msp.identity=error:msp.=debug:info",
			mspIdentity: zapcore.ErrorLevel,
			grpc:        zapcore.ErrorLevel,
			other:       zapcore.InfoLevel,
		},
		{
			name:        "debug default reaches msp.identity",
			logSpec:     "debug",
			spec:        "debug",
			mspIdentity: zapcore.DebugLevel,
			grpc:        zapcore.DebugLevel,
			other:       zapcore.DebugLevel,
		},
		{
			name:        "error default",
			logSpec:     "error",
			spec:        "error",
			mspIdentity: zapcore.ErrorLevel,
			grpc:        zapcore.ErrorLevel,
			other:       zapcore.ErrorLevel,
		},
		{
			name:        "fatal default stays quieter",
			logSpec:     "fatal",
			spec:        "fatal",
			mspIdentity: zapcore.FatalLevel,
			grpc:        zapcore.FatalLevel,
			other:       zapcore.FatalLevel,
		},
		{
			name:        "operator sets msp.identity",
			logSpec:     "msp.identity=warn:info",
			spec:        "grpc=error:msp.identity=warn:info",
			mspIdentity: zapcore.WarnLevel,
			grpc:        zapcore.ErrorLevel,
			other:       zapcore.InfoLevel,
		},
		{
			name:        "operator sets the exact name msp.identity",
			logSpec:     "msp.identity.=warn:info",
			spec:        "grpc=error:msp.identity.=warn:info",
			mspIdentity: zapcore.WarnLevel,
			grpc:        zapcore.ErrorLevel,
			other:       zapcore.InfoLevel,
		},
		{
			name:        "operator sets msp",
			logSpec:     "gossip,msp=debug:info",
			spec:        "grpc=error:gossip,msp=debug:info",
			mspIdentity: zapcore.DebugLevel,
			grpc:        zapcore.ErrorLevel,
			other:       zapcore.InfoLevel,
		},
		{
			name:        "operator sets grpc",
			logSpec:     "grpc=info:info",
			spec:        "msp.identity=error:grpc=info:info",
			mspIdentity: zapcore.ErrorLevel,
			grpc:        zapcore.InfoLevel,
			other:       zapcore.InfoLevel,
		},
		{
			name:        "operator sets the exact name grpc",
			logSpec:     "grpc.=warn:info",
			spec:        "msp.identity=error:grpc.=warn:info",
			mspIdentity: zapcore.ErrorLevel,
			grpc:        zapcore.WarnLevel,
			other:       zapcore.InfoLevel,
		},
		{
			name:        "operator sets grpc and msp.identity",
			logSpec:     "grpc,msp.identity=debug:info",
			spec:        "grpc,msp.identity=debug:info",
			mspIdentity: zapcore.DebugLevel,
			grpc:        zapcore.DebugLevel,
			other:       zapcore.InfoLevel,
		},
		{
			name:        "router and assembler quiet only grpc",
			quiet:       []quietLogger{quietGRPC},
			logSpec:     "info",
			spec:        "grpc=error:info",
			mspIdentity: zapcore.InfoLevel,
			grpc:        zapcore.ErrorLevel,
			other:       zapcore.InfoLevel,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			quiet := tc.quiet
			if quiet == nil {
				quiet = []quietLogger{quietGRPC, quietMSPIdentity}
			}
			spec, err := withQuietLoggers(tc.logSpec, quiet...)
			require.NoError(t, err)
			require.Equal(t, tc.spec, spec)

			levels := &flogging.LoggerLevels{}
			require.NoError(t, levels.ActivateSpec(spec))
			require.Equal(t, tc.mspIdentity, levels.Level("msp.identity"))
			require.Equal(t, tc.grpc, levels.Level("grpc"))
			require.Equal(t, tc.other, levels.Level("Consensus1"))
		})
	}

	t.Run("invalid spec", func(t *testing.T) {
		_, err := withQuietLoggers("info:bogus", quietGRPC, quietMSPIdentity)
		require.EqualError(t, err, "invalid logging specification 'info:bogus': bad segment 'bogus'")
	})
}
