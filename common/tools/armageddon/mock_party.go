/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package armageddon

import (
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/hyperledger/fabric-x-orderer/common/tools/mockparty"
	"github.com/hyperledger/fabric-x-orderer/common/types"
)

func runMockParty(configDir string, realParty int, roles string, criticalPath bool) {
	parsedRoles, err := parseRoles(roles)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Invalid roles: %v\n", err)
		os.Exit(1)
	}
	mp, err := mockparty.Start(mockparty.Options{
		ConfigDir:    configDir,
		RealParty:    types.PartyID(realParty),
		Roles:        parsedRoles,
		CriticalPath: criticalPath,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed starting mock party: %v\n", err)
		os.Exit(1)
	}
	logger.Infof("Mock party is running; real party is %d", realParty)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	mp.Stop()
}

// parseRoles parses "1:primary,2:secondary" into shard -> real party is primary.
func parseRoles(roles string) (map[types.ShardID]bool, error) {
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
