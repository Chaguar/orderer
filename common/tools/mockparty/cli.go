/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package mockparty

import (
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/alecthomas/kingpin"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-x-orderer/common/types"
)

// Command adds the mockParty command to app and returns it with the function that runs it.
func Command(app *kingpin.Application) (*kingpin.CmdClause, func()) {
	cmd := app.Command("mockParty", "Emulate the batchers and routers of all parties except one real party, for single-party evaluation")
	configDir := cmd.Flag("configDir", "The config directory produced by generate (holding party1, party2, ...)").Required().String()
	realParty := cmd.Flag("realParty", "The party ID that runs real nodes; all other parties are mocked").Required().Int()
	roles := cmd.Flag("roles", "Comma separated shard roles of the real batcher, e.g. 1:primary,2:secondary; unlisted shards are not steered").String()
	criticalPath := cmd.Flag("criticalPath", "Mocks contribute only f BAFs and acks per batch, so the real batcher is needed for every batch").Bool()
	verify := cmd.Flag("verify", "Mock secondaries verify pulled batches as a real secondary does (costs CPU on the mock machine)").Bool()
	ackDelay := cmd.Flag("ackDelay", "Delay every mock ack to the real primary, to imitate slower peers").Duration()
	storageDir := cmd.Flag("storageDir", "Where the mocks keep their state (default: mockparty-storage next to configDir); tmpfs is fine").String()
	return cmd, func() {
		parsedRoles, err := ParseRoles(*roles)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Invalid roles: %v\n", err)
			os.Exit(1)
		}
		run(Options{
			ConfigDir:    *configDir,
			RealParty:    types.PartyID(*realParty),
			Roles:        parsedRoles,
			CriticalPath: *criticalPath,
			Verify:       *verify,
			AckDelay:     *ackDelay,
			StorageDir:   *storageDir,
		})
	}
}

func run(opts Options) {
	mp, err := Start(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed starting mock party: %v\n", err)
		os.Exit(1)
	}
	logger := flogging.MustGetLogger("MockParty")
	logger.Infof("Mock party is running; real party is %d", opts.RealParty)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	mp.Stop()
}

// ParseRoles parses "1:primary,2:secondary" into shard -> real party is primary.
func ParseRoles(roles string) (map[types.ShardID]bool, error) {
	res := map[types.ShardID]bool{}
	if roles == "" {
		return res, nil
	}
	for _, item := range strings.Split(roles, ",") {
		shardStr, role, ok := strings.Cut(strings.TrimSpace(item), ":")
		if !ok {
			return nil, fmt.Errorf("expected shard:role, got %q", item)
		}
		shard, err := strconv.ParseUint(shardStr, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("bad shard in %q: %w", item, err)
		}
		switch role {
		case "primary":
			res[types.ShardID(shard)] = true
		case "secondary":
			res[types.ShardID(shard)] = false
		default:
			return nil, fmt.Errorf("role must be primary or secondary, got %q", role)
		}
	}
	return res, nil
}
