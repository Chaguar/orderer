/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package mockparty

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hyperledger/fabric-x-orderer/common/tools/armageddon"
	"github.com/hyperledger/fabric-x-orderer/common/tools/mockparty"
	"github.com/hyperledger/fabric-x-orderer/common/types"
	"github.com/hyperledger/fabric-x-orderer/test/utils"
	"github.com/hyperledger/fabric-x-orderer/testutil"
	"github.com/hyperledger/fabric-x-orderer/testutil/client"
	"github.com/hyperledger/fabric-x-orderer/testutil/signutil"
	"github.com/hyperledger/fabric-x-orderer/testutil/tx"
	"github.com/onsi/gomega/gexec"
	"github.com/stretchr/testify/require"
)

const numParties, numShards = 4, 2

type scenario struct {
	name      string
	realParty types.PartyID
	full      bool // run every party for real, no mocks (the reference for the comparison)
	opts      mockparty.Options
	evaluate  bool                            // load with armageddon.Evaluate instead of the exact-once check
	primaries map[types.ShardID]types.PartyID // expected primary of each shard in the delivered blocks
}

// TestSingleRealParty runs one real party (and the real consenters of all parties)
// against mocked batchers and routers, and checks what the real assembler delivers.
func TestSingleRealParty(t *testing.T) {
	armaBinaryPath, err := gexec.BuildWithEnvironment("github.com/hyperledger/fabric-x-orderer/cmd/arma",
		[]string{"GOPRIVATE=" + os.Getenv("GOPRIVATE")})
	require.NoError(t, err)
	defer gexec.CleanupBuildArtifacts()

	for _, sc := range []scenario{
		// Party 1 is the consensus leader. At term 0 it is secondary in both shards; steer shard 1 so it becomes primary.
		{
			name:      "leader, primary in shard 1, secondary in shard 2, verify, ack delay",
			realParty: 1,
			opts: mockparty.Options{
				Roles:    map[types.ShardID]bool{1: true, 2: false},
				Verify:   true,
				AckDelay: 5 * time.Millisecond,
			},
			primaries: map[types.ShardID]types.PartyID{1: 1, 2: 3},
		},
		// Party 2 is a consensus follower, primary of shard 1 and secondary of shard 2 at term 0.
		{
			name:      "follower, critical path",
			realParty: 2,
			opts:      mockparty.Options{CriticalPath: true},
			primaries: map[types.ShardID]types.PartyID{1: 2, 2: 3},
		},
		// The evaluation harness, against the mocks and against a full network, measured at the same party.
		{
			name:      "evaluate, mocked peers",
			realParty: 2,
			evaluate:  true,
			primaries: map[types.ShardID]types.PartyID{1: 2, 2: 3},
		},
		{
			name:      "evaluate, full network",
			realParty: 2,
			full:      true,
			evaluate:  true,
			primaries: map[types.ShardID]types.PartyID{1: 2, 2: 3},
		},
	} {
		t.Run(sc.name, func(t *testing.T) {
			runScenario(t, armaBinaryPath, sc)
		})
	}
}

func runScenario(t *testing.T, armaBinaryPath string, sc scenario) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	netInfo := testutil.CreateNetwork(t, configPath, numParties, numShards, "none", "none")
	defer netInfo.CleanUp()
	armageddon.NewCLI().Run([]string{"generate", "--config", configPath, "--output", dir})

	// Real nodes: everything of the real party, plus the consenters of all other parties.
	real := map[testutil.NodeName]*testutil.ArmaNodeInfo{}
	for name, info := range netInfo {
		if sc.full || name.PartyID == sc.realParty || name.NodeType == testutil.Consensus {
			real[name] = info
			continue
		}
		// Mocked (batchers and routers) or not needed (assemblers): free its ports.
		// The mocks give themselves their own storage.
		info.Close()
	}

	readyChan := make(chan string, len(real))
	armaNetwork := testutil.RunArmaNodes(t, dir, armaBinaryPath, readyChan, real)
	defer armaNetwork.Stop()
	testutil.WaitReady(t, readyChan, len(real), 30)

	if !sc.full {
		sc.opts.ConfigDir = filepath.Join(dir, "config")
		sc.opts.RealParty = sc.realParty
		mp, err := mockparty.Start(sc.opts)
		require.NoError(t, err)
		defer mp.Stop()
		require.Eventually(t, mp.Steered, 60*time.Second, 100*time.Millisecond)
	}

	uc, err := testutil.GetUserConfig(dir, sc.realParty)
	require.NoError(t, err)

	if sc.evaluate {
		primaries := map[types.ShardID]types.PartyID{}
		results, err := armageddon.Evaluate(armageddon.EvalOptions{
			UserConfig: uc,
			Party:      sc.realParty,
			Rates:      []int{200, 400},
			Duration:   3 * time.Second,
			Drain:      30 * time.Second,
			TxSize:     256,
			MinRatio:   0.5, // the steps are short, so pipeline latency weighs heavily on the measured rate
			Out:        os.Stdout,
			Primaries:  primaries,
		})
		require.NoError(t, err)
		require.Len(t, results, 2)
		for _, r := range results {
			require.True(t, r.Valid, "rate %d: %s", r.Rate, r.Reason)
			require.Equal(t, r.Sent, r.Delivered)
		}
		require.Equal(t, sc.primaries, primaries)
		return
	}

	broadcastClient := client.NewBroadcastTxClient(uc, 10*time.Second)
	defer broadcastClient.Stop()

	const totalTxs = 500
	for i := range totalTxs {
		env := tx.CreateStructuredEnvelope(tx.PrepareTxWithTimestamp(i, 64, []byte("mockparty")))
		require.NoError(t, broadcastClient.SendTx(env))
	}

	infos := utils.PullFromAssemblers(t, &utils.BlockPullerOptions{
		UserConfig:       uc,
		Parties:          []types.PartyID{sc.realParty},
		Transactions:     totalTxs,
		NeedVerification: true,
		Timeout:          60,
		ErrString:        "cancelled pull from assembler: %d",
		Signer:           signutil.CreateTestSigner(t, fmt.Sprintf("org%d", sc.realParty), dir),
	})
	info := infos[sc.realParty]
	require.Empty(t, info.Duplicate)
	require.False(t, info.TermChanged, "unexpected term change during the load")
	require.Equal(t, sc.primaries, info.Primary)
}
