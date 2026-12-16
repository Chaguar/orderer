/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package update implements the `chadmin compute-update` command, which
// computes the ConfigUpdate delta between the original and modified
// configuration. In JSON mode it reproduces the logic of `configtxlator
// proto_encode --type common.Config` on each input followed by `configtxlator
// compute_update`: each JSON config is encoded to a common.Config, and the
// delta between the two is written as a marshaled common.ConfigUpdate.
// The channel ID is not part of common.Config, so it is read
// from the current config block supplied to Run. In block mode the two
// configs, and the channel ID, are read from two config blocks.
package update

import (
	"os"

	"github.com/cockroachdb/errors"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"google.golang.org/protobuf/proto"

	"github.com/Chaguar/common/protolator"
	"github.com/Chaguar/common/tools/chadmin/core/helpers"
	"github.com/Chaguar/common/tools/configtxlator/update"
)

var logger = flogging.MustGetLogger("chadmin.compute-update")

// Handler executes the compute-update command.
type Handler struct{}

// New returns a compute-update command handler.
func New() *Handler {
	return &Handler{}
}

// Run implements `chadmin compute-update`. It encodes the current and modified
// configuration JSON at currentPath and modifiedPath to common.Config messages,
// computes the ConfigUpdate delta between them, stamps it with the channel ID
// read from the config block at currentBlockPath, and writes the marshaled
// ConfigUpdate to outputPath.
//
// The three inputs must all belong to the same channel: currentPath is expected
// to be the JSON decoded from currentBlockPath, and modifiedPath its edited
// copy. The delta is computed only from the two JSON configs, while the channel
// ID is taken only from the block. common.Config carries no channel ID, so a
// mismatch cannot be detected here: pass a block from a different channel and
// the resulting ConfigUpdate carries one channel's changes stamped with another
// channel's ID, which the orderer will reject on submission.
func (*Handler) Run(currentPath, modifiedPath, currentBlockPath, outputPath string) error {
	logger.Debugf("compute-update: current=%s modified=%s current-block=%s output=%s",
		currentPath, modifiedPath, currentBlockPath, outputPath)

	if err := helpers.RequireDistinctOutput(outputPath, currentPath, modifiedPath, currentBlockPath); err != nil {
		return err
	}

	current, err := encodeConfig(currentPath)
	if err != nil {
		return err
	}
	modified, err := encodeConfig(modifiedPath)
	if err != nil {
		return err
	}

	currentBlock, err := helpers.ReadAndDecodeConfigBlock(currentBlockPath)
	if err != nil {
		return err
	}
	channelID, err := channelIDOf(currentBlock, currentBlockPath)
	if err != nil {
		return err
	}

	if err := writeConfigUpdate(current, modified, channelID, outputPath); err != nil {
		return err
	}
	logger.Infof("computed config update for channel %s from %s and %s to %s",
		channelID, currentPath, modifiedPath, outputPath)
	return nil
}

// RunFromBlocks implements the block mode of `chadmin compute-update` (--pb). It
// decodes the config of the current config block at currentBlockPath and of the
// next block at nextBlockPath, the current block as edited by the modify
// commands, computes the ConfigUpdate delta between them, stamps it with the
// channel ID of the current block, and writes the marshaled ConfigUpdate to
// outputPath.
//
// Unlike the JSON inputs of Run, both blocks carry a channel ID, so a next block
// of another channel than the current block is rejected. The modify commands
// keep the config sequence of the block they edit, so a next block of another
// sequence was not edited from the current block, for example it was edited
// from an older config block, and is rejected too: its delta would revert the
// changes committed since.
func (*Handler) RunFromBlocks(currentBlockPath, nextBlockPath, outputPath string) error {
	logger.Debugf("compute-update --pb: current=%s next=%s output=%s", currentBlockPath, nextBlockPath, outputPath)

	if err := helpers.RequireDistinctOutput(outputPath, currentBlockPath, nextBlockPath); err != nil {
		return err
	}

	current, err := helpers.ReadAndDecodeConfigBlock(currentBlockPath)
	if err != nil {
		return err
	}
	next, err := helpers.ReadAndDecodeConfigBlock(nextBlockPath)
	if err != nil {
		return err
	}

	channelID, err := channelIDOf(current, currentBlockPath)
	if err != nil {
		return err
	}
	if nextChannelID := next.ChannelHeader.GetChannelId(); nextChannelID != channelID {
		return errors.Newf("config block %q is of channel %q, not of channel %q of config block %q",
			nextBlockPath, nextChannelID, channelID, currentBlockPath)
	}
	sequence := current.Config().GetSequence()
	if nextSequence := next.Config().GetSequence(); nextSequence != sequence {
		return errors.Newf("config block %q has config sequence %d, not sequence %d of config block %q: "+
			"it was not edited from that block", nextBlockPath, nextSequence, sequence, currentBlockPath)
	}

	if err := writeConfigUpdate(current.Config(), next.Config(), channelID, outputPath); err != nil {
		return err
	}
	logger.Infof("computed config update for channel %s from %s and %s to %s",
		channelID, currentBlockPath, nextBlockPath, outputPath)
	return nil
}

// writeConfigUpdate computes the ConfigUpdate delta from the current to the
// modified config, stamps it with channelID, and writes it, marshaled, to
// outputPath. Identical configs are rejected, and nothing is written.
func writeConfigUpdate(current, modified *cb.Config, channelID, outputPath string) error {
	configUpdate, err := update.Compute(current, modified)
	if err != nil {
		return errors.Wrap(err, "failed to compute config update")
	}
	configUpdate.ChannelId = channelID

	out, err := proto.Marshal(configUpdate)
	if err != nil {
		return errors.Wrap(err, "failed to marshal config update")
	}
	if err := os.WriteFile(outputPath, out, 0o600); err != nil {
		return errors.Wrapf(err, "failed to write output %q", outputPath)
	}
	return nil
}

// channelIDOf returns the channel ID in the channel header of block, the
// decoded config block read from path, which is the channel the ConfigUpdate
// targets. An empty channel ID is rejected.
func channelIDOf(block *helpers.ConfigBlock, path string) (string, error) {
	channelID := block.ChannelHeader.GetChannelId()
	if channelID == "" {
		return "", errors.Newf("config block %q has an empty channel id", path)
	}
	return channelID, nil
}

// encodeConfig reads the configuration JSON at path and encodes it to a
// common.Config, mirroring `configtxlator proto_encode --type common.Config`.
func encodeConfig(path string) (*cb.Config, error) {
	input, err := os.Open(path)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to open config %q", path)
	}
	defer func() { _ = input.Close() }()

	config := &cb.Config{}
	if err := protolator.DeepUnmarshalJSON(input, config); err != nil {
		return nil, errors.Wrapf(err, "failed to decode config %q", path)
	}
	return config, nil
}
