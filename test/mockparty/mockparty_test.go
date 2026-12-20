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

// TestSingleRealParty runs one real party (and the real consenters of all parties)
// against mocked batchers and routers, and checks that the real assembler delivers every transaction.
func TestSingleRealParty(t *testing.T) {
	armaBinaryPath, err := gexec.BuildWithEnvironment("github.com/hyperledger/fabric-x-orderer/cmd/arma",
		[]string{"GOPRIVATE=" + os.Getenv("GOPRIVATE")})
	require.NoError(t, err)
	defer gexec.CleanupBuildArtifacts()

	for _, tt := range []struct {
		name         string
		realParty    types.PartyID
		roles        map[types.ShardID]bool
		criticalPath bool
		primaries    map[types.ShardID]types.PartyID // expected primary of each shard in the delivered blocks
	}{
		// Party 1 is the consensus leader. At term 0 it is secondary in both shards; steer shard 1 so it becomes primary.
		{
			name:      "leader, primary in shard 1, secondary in shard 2",
			realParty: 1,
			roles:     map[types.ShardID]bool{1: true, 2: false},
			primaries: map[types.ShardID]types.PartyID{1: 1, 2: 3},
		},
		// Party 2 is a consensus follower, primary of shard 1 and secondary of shard 2 at term 0.
		{
			name:         "follower, critical path",
			realParty:    2,
			criticalPath: true,
			primaries:    map[types.ShardID]types.PartyID{1: 2, 2: 3},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			runSingleRealParty(t, armaBinaryPath, tt.realParty, tt.roles, tt.criticalPath, tt.primaries)
		})
	}
}

func runSingleRealParty(t *testing.T, armaBinaryPath string, realParty types.PartyID,
	roles map[types.ShardID]bool, criticalPath bool, primaries map[types.ShardID]types.PartyID,
) {
	const numParties, numShards = 4, 2

	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	netInfo := testutil.CreateNetwork(t, configPath, numParties, numShards, "none", "none")
	defer netInfo.CleanUp()
	armageddon.NewCLI().Run([]string{"generate", "--config", configPath, "--output", dir})

	// Real nodes: everything of the real party, plus the consenters of all other parties.
	real := map[testutil.NodeName]*testutil.ArmaNodeInfo{}
	for name, info := range netInfo {
		if name.PartyID == realParty || name.NodeType == testutil.Consensus {
			real[name] = info
			continue
		}
		// Not real: free its ports. Assemblers of other parties are not needed at all.
		info.Close()
		if name.NodeType == testutil.Assembler {
			continue
		}
		// Mocked node: give it its own storage.
		nodeFile := "local_config_router"
		if name.NodeType == testutil.Batcher {
			nodeFile = "local_config_batcher"
		}
		shard := ""
		if name.ShardID != 0 {
			shard = fmt.Sprint(name.ShardID)
		}
		storage := filepath.Join(dir, "storage", fmt.Sprintf("party%d", name.PartyID), "mock"+name.NodeType.String()+shard)
		require.NoError(t, os.MkdirAll(storage, 0o755))
		nodeConfigPath := filepath.Join(dir, "config", fmt.Sprintf("party%d", name.PartyID), nodeFile+shard+".yaml")
		testutil.EditDirectoryInNodeConfigYAML(t, nodeConfigPath, storage, "", 0)
	}

	readyChan := make(chan string, len(real))
	armaNetwork := testutil.RunArmaNodes(t, dir, armaBinaryPath, readyChan, real)
	defer armaNetwork.Stop()
	testutil.WaitReady(t, readyChan, len(real), 30)

	mp, err := mockparty.Start(mockparty.Options{
		ConfigDir:    filepath.Join(dir, "config"),
		RealParty:    realParty,
		Roles:        roles,
		CriticalPath: criticalPath,
	})
	require.NoError(t, err)
	defer mp.Stop()
	require.Eventually(t, mp.Steered, 60*time.Second, 100*time.Millisecond)

	uc, err := testutil.GetUserConfig(dir, realParty)
	require.NoError(t, err)
	broadcastClient := client.NewBroadcastTxClient(uc, 10*time.Second)
	defer broadcastClient.Stop()

	const totalTxs = 500
	for i := range totalTxs {
		env := tx.CreateStructuredEnvelope(tx.PrepareTxWithTimestamp(i, 64, []byte("mockparty")))
		require.NoError(t, broadcastClient.SendTx(env))
	}

	infos := utils.PullFromAssemblers(t, &utils.BlockPullerOptions{
		UserConfig:       uc,
		Parties:          []types.PartyID{realParty},
		Transactions:     totalTxs,
		NeedVerification: true,
		Timeout:          60,
		ErrString:        "cancelled pull from assembler: %d",
		Signer:           signutil.CreateTestSigner(t, fmt.Sprintf("org%d", realParty), dir),
	})
	info := infos[realParty]
	require.Empty(t, info.Duplicate)
	require.False(t, info.TermChanged, "unexpected term change during the load")
	require.Equal(t, primaries, info.Primary)
}
