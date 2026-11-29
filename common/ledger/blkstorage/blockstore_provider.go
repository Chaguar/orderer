/*
Copyright IBM Corp. 2017 All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package blkstorage

import (
	"errors"
	"fmt"
	"os"

	"github.com/Chaguar/common/tools/fileutil"
	"github.com/Chaguar/orderer/common/ledger/dataformat"
	"github.com/Chaguar/orderer/common/ledger/util/kvdb"

	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-lib-go/common/metrics"
)

var logger = flogging.MustGetLogger("blkstorage")

// BlockStoreProvider provides handle to block storage - this is not thread-safe
type BlockStoreProvider struct {
	conf       *Conf
	dbProvider *kvdb.Provider
	stats      *stats
}

// NewProvider constructs a filesystem based block store provider
func NewProvider(conf *Conf, metricsProvider metrics.Provider) (*BlockStoreProvider, error) {
	dbConf := &kvdb.Conf{
		DBPath: conf.getIndexDir(),
		// The index holds only the block-number index, which is the format every orderer ledger has
		// ever been written in. An empty expected format also means the index carries no format
		// stamp, so it stays rebuildable by deleting it.
		ExpectedFormat: dataformat.PreviousFormat,
	}

	p, err := kvdb.NewProvider(dbConf)
	if err != nil {
		return nil, err
	}

	dirPath := conf.getChainsDir()
	if _, err := os.Stat(dirPath); err != nil {
		if !os.IsNotExist(err) { // NotExist is the only permitted error type
			return nil, fmt.Errorf("failed to read ledger directory %s: %w", dirPath, err)
		}

		logger.Info("Creating new file ledger directory at", dirPath)
		if err = os.MkdirAll(dirPath, 0o755); err != nil {
			return nil, fmt.Errorf("failed to create ledger directory: %s: %w", dirPath, err)
		}
	}

	stats := newStats(metricsProvider)
	return &BlockStoreProvider{conf, p, stats}, nil
}

// Open opens a block store for given ledgerid.
// If a blockstore is not existing, this method creates one
// This method should be invoked only once for a particular ledgerid
func (p *BlockStoreProvider) Open(ledgerid string) (*BlockStore, error) {
	return p.OpenWithLastConfigLocator(ledgerid, NoConfigBlocks{})
}

// OpenWithLastConfigLocator opens a block store whose prunes keep a copy of the config block the new bound
// would hide, as located by locateLastConfig. A ledger without config blocks, such as a batcher's, uses Open,
// which passes NoConfigBlocks.
func (p *BlockStoreProvider) OpenWithLastConfigLocator(
	ledgerid string, locateLastConfig LastConfigBlockLocator,
) (*BlockStore, error) {
	// Checked before anything is opened or written, so that a refused open leaves nothing behind.
	if locateLastConfig == nil {
		return nil, errors.New("no config block locator; a ledger without config blocks uses NoConfigBlocks")
	}
	indexStoreHandle := p.dbProvider.GetDBHandle(ledgerid)
	return newBlockStore(ledgerid, p.conf, indexStoreHandle, p.stats, locateLastConfig)
}

// Exists tells whether the BlockStore with given id exists
func (p *BlockStoreProvider) Exists(ledgerid string) (bool, error) {
	exists, err := fileutil.DirExists(p.conf.getLedgerBlockDir(ledgerid))
	return exists, err
}

// Drop drops blockstore data (block index and blocks directory) for the given ledgerid (channelID).
// It is not an error if the channel does not exist.
// This function is not error safe. If this function returns an error or a crash takes place, it is highly likely
// that the data for this ledger is left in an inconsistent state. Opening the ledger again or reusing the previously
// opened ledger can show unknown behavior.
func (p *BlockStoreProvider) Drop(ledgerid string) error {
	exists, err := p.Exists(ledgerid)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	if err := p.dbProvider.Drop(ledgerid); err != nil {
		return err
	}
	if err := os.RemoveAll(p.conf.getLedgerBlockDir(ledgerid)); err != nil {
		return err
	}
	return fileutil.SyncDir(p.conf.getChainsDir())
}

// List lists the ids of the existing ledgers
func (p *BlockStoreProvider) List() ([]string, error) {
	return fileutil.ListSubdirs(p.conf.getChainsDir())
}

// Close closes the BlockStoreProvider
func (p *BlockStoreProvider) Close() {
	p.dbProvider.Close()
}
