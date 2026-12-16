/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package identity

import (
	"crypto/mldsa"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Chaguar/common/api/ordererpb"
	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/common/tools/chadmin/core/cli"
	"github.com/Chaguar/common/tools/chadmin/core/decode"
	"github.com/Chaguar/common/tools/chadmin/core/follow"
	"github.com/Chaguar/common/tools/chadmin/core/ledger"
	"github.com/Chaguar/common/tools/chadmin/core/modify"
	chadmintx "github.com/Chaguar/common/tools/chadmin/core/tx"
	"github.com/Chaguar/common/tools/chadmin/core/update"
	"github.com/Chaguar/common/tools/cryptogen"
	"github.com/Chaguar/orderer/common/tools/armageddon"
	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/common/utils"
	"github.com/Chaguar/orderer/testutil"
	"github.com/Chaguar/orderer/testutil/client"
	"github.com/Chaguar/orderer/testutil/tx"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// followTimeout bounds how long chadmin follow waits for a quorum of assemblers to commit a config block.
const followTimeout = 2 * time.Minute

// TestMigratePartyToMLDSAWithChadmin checks that chadmin, the tool operators use to make config updates, can carry
// one party of a running network from its signature scheme to ML-DSA, while the other parties stay on the old
// scheme. TestMigrateNetworkToMLDSA covers the same CA rotation flow
// for every party, but builds its config updates with the orderer's test helper, configutil; here every config
// update is made with chadmin's commands only, as an operator runs them.
//
// Each config update is made by chadminOperator.configUpdate, in the order an operator follows:
//   - `chadmin modify ...` edits a copy of the last config block (the "next" block);
//   - `chadmin compute-update --pb` computes the config update from the last config block to the next one;
//   - `chadmin tx endorse` signs the update as the admin of each party, and `chadmin tx merge` merges the signatures;
//   - `chadmin tx send` submits it to all the routers, as the admin of party 2, a party that is not migrated;
//   - `chadmin follow` waits for a quorum of assemblers to commit it, and its agreed config block is the last config
//     block of the next update.
//
// Scenario, for a network that starts on ECDSA and for one that starts on Ed25519:
//  1. Run an arma network of 4 parties and one shard, and submit transactions as the client of party 1.
//  2. Migrate party 1 to ML-DSA-87 with the three config updates of the CA rotation flow. After each of them, submit
//     txs as the client of party 1 and pull all the blocks from every assembler, to show that the network keeps
//     ordering and delivering, and that party 1 works with the parties that stay on the old scheme:
//     a. Trust the new CAs of party 1 alongside its old ones (`modify party ca add`). Every node restarts
//     dynamically.
//     b. Replace the TLS and signing certificates of every node of party 1 with ones of its new CAs (`modify party
//     node`), and point the node OUs of its org at its new signing CA (`modify party ca node-ous`). The old admin of
//     party 1 endorses this update, as its new admin is an admin only once the node OUs move; the new admin endorses
//     the next updates. The nodes of party 1 enter pending admin and are restarted with their new crypto material.
//     c. Replace the known certificates of the org of party 1 with the ones of its new CA (`modify orderer
//     known-certs set`), and remove its old CAs (`modify party ca remove`). Every node restarts dynamically.
//  3. Expect every CA and node certificate of party 1 to have an ML-DSA-87 key, and those of the other parties to
//     have keys of the old scheme.
//  4. Expect the old identities and certificates of party 1 to be rejected:
//     - a tx signed by its old client identity is rejected by the routers;
//     - a config update of its org's known certificates, which only its admin can authorize, is rejected by the
//     routers when its old admin endorses it, and no config block is committed;
//     - a tx sent over a connection with the old TLS certificate of its client fails.
func TestMigratePartyToMLDSAWithChadmin(t *testing.T) {
	for _, from := range []string{cryptogen.ECDSA, cryptogen.ED25519} {
		t.Run(from, func(t *testing.T) {
			testMigratePartyWithChadmin(t, from, cryptogen.MLDSA87)
		})
	}
}

// testMigratePartyWithChadmin runs the scenario of TestMigratePartyToMLDSAWithChadmin from the scheme of keys of
// keyAlgorithm from to that of keys of keyAlgorithm to.
func testMigratePartyWithChadmin(t *testing.T, from, to string) {
	// Party 1 is migrated, and its client submits the txs; the admin of party 2 submits the config updates.
	const migrated types.PartyID = 1
	n := startReconfigNetworkWithKeyAlgorithm(t, 4, migrated, from)
	operator := newChadminOperator(t, n, 2)
	n.submitAndPull(t, "before the migration")

	// The three config updates of the CA rotation flow, each followed by txs and pulls.
	migration := newChadminPartyMigration(t, n, operator, migrated, to)
	migration.trustNewCAs(t)
	n.submitAndPull(t, fmt.Sprintf("after trusting the new CAs of party %d", migrated))
	migration.replaceNodeCerts(t)
	n.submitAndPull(t, fmt.Sprintf("after replacing the node certificates of party %d", migrated))
	migration.removeOldCAs(t)
	n.submitAndPull(t, fmt.Sprintf("after removing the old CAs of party %d", migrated))

	// Only party 1 moved to the new scheme.
	for _, partyConfig := range n.reloadLastConfig(t).GetPartiesConfig() {
		wantAlgorithm := from
		if types.PartyID(partyConfig.PartyID) == migrated {
			wantAlgorithm = to
		}
		requirePartyCertsAlgorithm(t, partyConfig.PartyID, partyCerts(partyConfig), wantAlgorithm)
	}

	// The old identities and certificates of party 1 are no longer accepted.
	migration.requireOldIdentityRejected(t, n)
	migration.requireOldAdminRejected(t)
	migration.requireOldTLSCertRejected(t)
}

// chadminPartyMigration migrates one party to new crypto material with the config updates of the CA rotation flow,
// which a chadminOperator makes. It generates the material, and replaces the party's material on disk, as
// partyCARotation does.
type chadminPartyMigration struct {
	*partyCARotation
	n        *reconfigNetwork
	operator *chadminOperator
	// oldDir holds a copy of the party's old crypto material: its CA certificates, its admin and its client.
	oldDir string
	// oldAdminConfig is the path of the chadmin config of the party's old admin, in oldDir.
	oldAdminConfig string
}

// newChadminPartyMigration copies the old crypto material of party aside, and generates its new crypto material,
// whose keys use keyAlgorithm.
func newChadminPartyMigration(
	t *testing.T, n *reconfigNetwork, operator *chadminOperator, party types.PartyID, keyAlgorithm string,
) *chadminPartyMigration {
	oldDir := filepath.Join(n.dir, fmt.Sprintf("old_crypto_party%d", party))
	require.NoError(t, copyDir(n.orgDir(party), oldDir, copyAllPredicate, false))
	m := &chadminPartyMigration{
		partyCARotation: newPartyCARotation(t, n, party, keyAlgorithm),
		n:               n,
		operator:        operator,
		oldDir:          oldDir,
	}
	m.oldAdminConfig = operator.writeAdminConfig(t, party, fmt.Sprintf("old-admin%d.yaml", party), oldDir)
	return m
}

// trustNewCAs is step 1: trust the party's new CAs alongside its old ones, with `chadmin modify party ca add`. Every
// node restarts dynamically.
func (m *chadminPartyMigration) trustNewCAs(t *testing.T) {
	start := time.Now()
	m.operator.configUpdate(t, []string{
		"party", "ca", "add", "--party", m.partyFlag(),
		"--sign-cert", m.signCAPath(m.newOrgDir), "--tls-cert", m.tlsCAPath(m.newOrgDir),
	})
	m.n.waitForDynamicRestart(t, allNodeTypes, m.n.parties)
	partyConfig := m.n.partyConfig(t, m.party)
	require.Contains(t, partyConfig.GetCACerts(), m.newSignCA)
	require.Contains(t, partyConfig.GetTLSCACerts(), m.newTLSCA)
	m.n.uc.TLSCACerts = append(m.n.uc.TLSCACerts, m.newTLSCA)
	t.Logf("trusting the new CAs of party %d took %s", m.party, time.Since(start))
}

// replaceNodeCerts is step 2: replace the TLS and signing certificates of every node of the party with ones issued by
// its new CAs, with `chadmin modify party node`, and point its org's node OUs at its new signing CA, with `chadmin
// modify party ca node-ous`. The party's nodes enter pending admin and are restarted with their new crypto material,
// while the other nodes restart dynamically. The party's admin endorses the update with its old identity, as its new
// one is an admin only once the node OUs point at the new CA; it endorses the next updates with its new identity.
func (m *chadminPartyMigration) replaceNodeCerts(t *testing.T) {
	start := time.Now()
	require.NoError(t, copyDir(m.newOrgDir, m.n.orgDir(m.party), copyNonCAFilesPredicate, false))
	var commands [][]string
	for _, node := range m.nodes() {
		command := []string{"party", "node", "--party", m.partyFlag(), "--role", node.role}
		if node.role == "batcher" {
			command = append(command, "--shard", fmt.Sprint(node.shard))
		}
		commands = append(commands, append(command,
			"--tls-cert", filepath.Join(node.dir, "tls", "server.crt"),
			"--sign-cert", filepath.Join(node.dir, "msp", "signcerts", node.name+"-cert.pem")))
	}
	commands = append(commands, []string{
		"party", "ca", "node-ous", "--party", m.partyFlag(), "--sign-cert", m.signCAPath(m.newOrgDir),
	})
	m.operator.configUpdate(t, commands...)
	m.operator.adminConfigs[m.party] = m.operator.writeAdminConfig(t, m.party,
		fmt.Sprintf("new-admin%d.yaml", m.party), m.newOrgDir)
	m.n.adminRestart(t, allNodeTypes, []types.PartyID{m.party})
	m.n.waitForDynamicRestart(t, allNodeTypes, m.n.otherParties(m.party))
	t.Logf("replacing the node certificates of party %d took %s", m.party, time.Since(start))
}

// removeOldCAs is step 3: replace the party's org known certificates with the ones of its new CA, with `chadmin
// modify orderer known-certs set`, and remove its old CAs, with `chadmin modify party ca remove`. Every node restarts
// dynamically.
func (m *chadminPartyMigration) removeOldCAs(t *testing.T) {
	start := time.Now()
	require.NoError(t, os.RemoveAll(m.n.orgDir(m.party)))
	require.NoError(t, copyDir(m.newOrgDir, m.n.orgDir(m.party), copyAllPredicate, false))
	knownCerts := []string{"orderer", "known-certs", "set", "--org", m.org}
	for _, cert := range m.knownCertPaths(t) {
		knownCerts = append(knownCerts, "--cert", cert)
	}
	m.operator.configUpdate(t, knownCerts, []string{
		"party", "ca", "remove", "--party", m.partyFlag(),
		"--sign-cert", m.signCAPath(m.oldDir), "--tls-cert", m.tlsCAPath(m.oldDir),
	})
	m.n.waitForDynamicRestart(t, allNodeTypes, m.n.parties)
	partyConfig := m.n.partyConfig(t, m.party)
	require.Equal(t, [][]byte{m.newSignCA}, partyConfig.GetCACerts())
	require.Equal(t, [][]byte{m.newTLSCA}, partyConfig.GetTLSCACerts())
	t.Logf("removing the old CAs of party %d took %s", m.party, time.Since(start))
}

// requireOldAdminRejected requires a config update of the party's org endorsed by the party's old admin identity to
// be rejected by every router, and no config block to be committed. The update removes a known certificate of the
// party's org, which only the party's admin can authorize, and is endorsed by the admins of all the parties. As no
// router accepts it, no router forwards it to be ordered, so no config block can be committed later.
func (m *chadminPartyMigration) requireOldAdminRejected(t *testing.T) {
	adminConfigs := make(map[types.PartyID]string, len(m.operator.adminConfigs))
	for party, adminConfig := range m.operator.adminConfigs {
		adminConfigs[party] = adminConfig
	}
	adminConfigs[m.party] = m.oldAdminConfig
	update := m.operator.prepareUpdate(t, []string{
		"orderer", "known-certs", "remove", "--org", m.org, "--cert", m.knownCertPaths(t)[0],
	})
	require.ErrorContains(t, m.operator.trySend(m.operator.endorse(t, update, adminConfigs)),
		fmt.Sprintf("acknowledged by 0 of %d routers", len(m.n.parties)))
	m.operator.requireLastConfigBlock(t)
}

// requireOldTLSCertRejected requires a transaction sent over a connection with the old TLS certificate of the party's
// client to fail, though signed by the client's new identity, and the same transaction sent over a connection with
// the client's new TLS certificate to succeed, so that the old TLS certificate is the reason of the failure.
func (m *chadminPartyMigration) requireOldTLSCertRejected(t *testing.T) {
	m.n.reloadClientTLS(t)
	uc := *m.n.uc
	tlsDir := filepath.Join(m.oldDir, "users", "client@"+m.org, "tls")
	var err error
	uc.TLSPrivateKey, err = utils.ReadPem(filepath.Join(tlsDir, "client.key"))
	require.NoError(t, err)
	uc.TLSCertificate, err = utils.ReadPem(filepath.Join(tlsDir, "client.crt"))
	require.NoError(t, err)

	signer, cert, err := testutil.LoadCryptoMaterialsFromDir(t, m.n.uc.MSPDir)
	require.NoError(t, err)
	env := tx.CreateSignedStructuredEnvelope(
		tx.PrepareTxWithTimestamp(m.n.totalTxNumber, 64, []byte("sessionNumber")), signer, cert, m.org)
	require.NotNil(t, env)

	oldTLSClient := client.NewBroadcastTxClient(&uc, 10*time.Second)
	defer oldTLSClient.Stop()
	err = oldTLSClient.SendTxTo(env, m.party)
	require.Error(t, err)
	t.Logf("a tx over a connection with the old TLS certificate of party %d failed: %v", m.party, err)

	newTLSClient := client.NewBroadcastTxClient(m.n.uc, 10*time.Second)
	defer newTLSClient.Stop()
	require.NoError(t, newTLSClient.SendTxTo(env, m.party))
	m.n.totalTxNumber++
}

// nodes returns the nodes of the party.
func (m *chadminPartyMigration) nodes() []migratedNode {
	nodeDir := func(name string) string {
		return filepath.Join(m.newOrgDir, "orderers", fmt.Sprintf("party%d", m.party), name)
	}
	nodes := []migratedNode{
		{role: "router", name: "router", dir: nodeDir("router")},
		{role: "consenter", name: "consenter", dir: nodeDir("consenter")},
		{role: "assembler", name: "assembler", dir: nodeDir("assembler")},
	}
	for shard := types.ShardID(1); int(shard) <= m.n.numOfShards; shard++ {
		name := fmt.Sprintf("batcher%d", shard)
		nodes = append(nodes, migratedNode{role: "batcher", shard: shard, name: name, dir: nodeDir(name)})
	}
	return nodes
}

// knownCertPaths returns the paths of the known certificates of the party's new crypto material.
func (m *chadminPartyMigration) knownCertPaths(t *testing.T) []string {
	dir := filepath.Join(m.newOrgDir, "msp", "knowncerts")
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var paths []string
	for _, entry := range entries {
		if !entry.IsDir() {
			paths = append(paths, filepath.Join(dir, entry.Name()))
		}
	}
	require.NotEmpty(t, paths)
	return paths
}

func (m *chadminPartyMigration) partyFlag() string {
	return fmt.Sprint(m.party)
}

// signCAPath returns the path of the party's signing CA certificate in the org dir orgDir.
func (m *chadminPartyMigration) signCAPath(orgDir string) string {
	return filepath.Join(orgDir, "msp", "cacerts", m.org+"-CA-cert.pem")
}

// tlsCAPath returns the path of the party's TLS CA certificate in the org dir orgDir.
func (m *chadminPartyMigration) tlsCAPath(orgDir string) string {
	return filepath.Join(orgDir, "msp", "tlscacerts", "tls"+m.org+"-CA-cert.pem")
}

// migratedNode is a node of the migrated party, as chadmin modify party node selects it.
type migratedNode struct {
	// role is the node's --role, and shard its --shard, for a batcher.
	role  string
	shard types.ShardID
	// name is the node's name in its crypto material, and dir its crypto dir in the party's new crypto material.
	name string
	dir  string
}

// chadminOperator makes the config updates of a reconfigNetwork with chadmin, as the network's admins do: it edits
// a copy of the network's last config block with `chadmin modify`, computes the update with `chadmin compute-update
// --pb`, has the admins endorse it with `chadmin tx endorse` and merges their endorsements with `chadmin tx merge`,
// and submits it with `chadmin tx send`. It then waits for it with `chadmin follow`, whose agreed config block is
// the one the next update builds on.
type chadminOperator struct {
	n *reconfigNetwork
	// dir holds the chadmin configs of the admins and the files of the config updates.
	dir string
	// submitter is the party whose admin submits the config updates and follows the ledger.
	submitter types.PartyID
	// adminConfigs are the paths of the chadmin configs of the admins of the parties.
	adminConfigs map[types.PartyID]string
	// currentBlock is the network's last config block, as chadmin read it from the assemblers.
	currentBlock string
	// updates counts the config updates, to name their files.
	updates int
}

// newChadminOperator writes a chadmin config for the admin of each party of n, whose crypto material is in the
// party's org dir, and fetches the network's last config block with `chadmin ledger config`, as the admin of
// submitter.
func newChadminOperator(t *testing.T, n *reconfigNetwork, submitter types.PartyID) *chadminOperator {
	o := &chadminOperator{
		n:            n,
		dir:          filepath.Join(n.dir, "chadmin"),
		submitter:    submitter,
		adminConfigs: make(map[types.PartyID]string, len(n.parties)),
	}
	require.NoError(t, os.MkdirAll(o.dir, 0o755))
	for _, party := range n.parties {
		o.adminConfigs[party] = o.writeAdminConfig(t, party, fmt.Sprintf("admin%d.yaml", party), n.orgDir(party))
	}

	o.currentBlock = filepath.Join(o.dir, "config0.block")
	o.run(t, "ledger", "config", "latest", "--config", o.adminConfigs[submitter],
		"--current-block", n.lastConfigBlockPath, "--output", o.currentBlock)
	return o
}

// writeAdminConfig writes, as name in the operator's dir, the chadmin config of the admin of party whose crypto
// material is in orgDir, and returns its path.
func (o *chadminOperator) writeAdminConfig(t *testing.T, party types.PartyID, name, orgDir string) string {
	org := fmt.Sprintf("org%d", party)
	adminDir := filepath.Join(orgDir, "users", "Admin@"+org)
	content, err := yaml.Marshal(map[string]any{
		"msp": map[string]string{"localMspID": org, "localMspDir": filepath.Join(adminDir, "msp")},
		"tls": map[string]any{
			"enabled":    true,
			"clientCert": filepath.Join(adminDir, "tls", "client.crt"),
			"clientKey":  filepath.Join(adminDir, "tls", "client.key"),
		},
	})
	require.NoError(t, err)
	path := filepath.Join(o.dir, name)
	require.NoError(t, os.WriteFile(path, content, 0o600))
	return path
}

// configUpdate makes one config update with chadmin: it applies the modify commands to a copy of the last config
// block, has the admins of all the parties endorse the update, submits it, and follows it until a quorum of
// assemblers commits it. Each modify command is the arguments of `chadmin modify`, without --block.
func (o *chadminOperator) configUpdate(t *testing.T, modifyCommands ...[]string) {
	update := o.prepareUpdate(t, modifyCommands...)
	o.send(t, o.endorse(t, update, o.adminConfigs))
	o.follow(t)
}

// prepareUpdate applies the modify commands to a copy of the last config block, and computes the config update from
// the last config to the modified one. It returns the update's path.
func (o *chadminOperator) prepareUpdate(t *testing.T, modifyCommands ...[]string) string {
	o.updates++
	next := o.path(".next.block")
	require.NoError(t, armageddon.CopyFile(o.currentBlock, next))
	for _, command := range modifyCommands {
		o.run(t, slices.Concat([]string{"modify"}, command, []string{"--block", next})...)
	}

	update := o.path(".update.pb")
	o.run(t, "compute-update", "--pb", o.currentBlock, next, "--output", update)
	return update
}

// endorse has each admin of adminConfigs endorse the update, and merges their endorsements. It returns the path of
// the endorsed update.
func (o *chadminOperator) endorse(t *testing.T, update string, adminConfigs map[types.PartyID]string) string {
	var endorsements []string
	for party, adminConfig := range adminConfigs {
		endorsement := o.path(fmt.Sprintf(".endorsement%d.pb", party))
		o.run(t, "tx", "endorse", update, "--config", adminConfig, "--output", endorsement)
		endorsements = append(endorsements, endorsement)
	}
	endorsed := o.path(".endorsed.pb")
	o.run(t, slices.Concat([]string{"tx", "merge"}, endorsements, []string{"--output", endorsed})...)
	return endorsed
}

// send submits the endorsed update to all the routers, as the admin of submitter.
func (o *chadminOperator) send(t *testing.T, endorsed string) {
	require.NoError(t, o.trySend(endorsed))
	o.n.totalTxNumber++
	o.n.configSeq++
}

// trySend submits the endorsed update to all the routers, as the admin of submitter, and returns chadmin's error.
func (o *chadminOperator) trySend(endorsed string) error {
	return runChadmin("tx", "send", endorsed, "--config", o.adminConfigs[o.submitter],
		"--current-block", o.currentBlock, "--output", o.path(".tx.pb"))
}

// follow waits for a quorum of assemblers to commit the config block of the update sent last, and makes it the block
// the next update builds on.
func (o *chadminOperator) follow(t *testing.T) {
	committed := filepath.Join(o.dir, fmt.Sprintf("config%d.block", o.updates))
	o.run(t, "follow", "--config", o.adminConfigs[o.submitter], "--current-block", o.currentBlock,
		"--timeout", followTimeout.String(), "--output", committed)
	o.currentBlock = committed
}

// requireLastConfigBlock requires the last config block that the assemblers serve to be the one the next update
// builds on: no config update was committed since.
func (o *chadminOperator) requireLastConfigBlock(t *testing.T) {
	latest := o.path(".latest.block")
	o.run(t, "ledger", "config", "latest", "--config", o.adminConfigs[o.submitter],
		"--current-block", o.currentBlock, "--output", latest)
	// The assemblers sign their blocks, so the blocks are compared by number, not by their bytes.
	require.Equal(t, blockNumber(t, o.currentBlock), blockNumber(t, latest),
		"a config block was committed after %s", o.currentBlock)
}

// path returns the path of a file of the current config update, with suffix.
func (o *chadminOperator) path(suffix string) string {
	return filepath.Join(o.dir, fmt.Sprintf("update%d%s", o.updates, suffix))
}

// run runs chadmin with args, and fails the test if it fails.
func (o *chadminOperator) run(t *testing.T, args ...string) {
	t.Helper()
	require.NoError(t, runChadmin(args...), "chadmin %v", args)
}

// runChadmin runs chadmin with args, in process, with the handlers its main wires. The CLI requires every handler,
// decode included, though the test does not run decode.
func runChadmin(args ...string) error {
	return cli.New(cli.Handlers{
		Ledger: ledger.New(),
		Decode: decode.New(),
		Update: update.New(),
		Tx:     chadmintx.New(),
		Follow: follow.New(),
		Modify: modify.New(),
	}, "test").Run(args)
}

// blockNumber returns the number of the block in the file at path.
func blockNumber(t *testing.T, path string) uint64 {
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	block, err := protoutil.UnmarshalBlock(content)
	require.NoError(t, err)
	return block.GetHeader().GetNumber()
}

// partyCerts returns the CA certificates of a party's config, and the TLS and signing certificates of its nodes.
func partyCerts(partyConfig *ordererpb.PartyConfig) [][]byte {
	nodes := []*ordererpb.NodeConfig{
		partyConfig.GetRouterConfig().GetNodeConfig(),
		partyConfig.GetConsenterConfig().GetNodeConfig(),
		partyConfig.GetAssemblerConfig().GetNodeConfig(),
	}
	for _, batcher := range partyConfig.GetBatchersConfig() {
		nodes = append(nodes, batcher.GetNodeConfig())
	}
	certs := slices.Concat(partyConfig.GetCACerts(), partyConfig.GetTLSCACerts())
	for _, node := range nodes {
		certs = append(certs, node.GetClientTlsCert(), node.GetServerTlsCert(), node.GetSignCert())
	}
	return certs
}

// requirePartyCertsAlgorithm requires each certificate of party to have a key of keyAlgorithm.
func requirePartyCertsAlgorithm(t *testing.T, party uint32, certs [][]byte, keyAlgorithm string) {
	require.NotEmpty(t, certs)
	for _, certBytes := range certs {
		cert, err := utils.Parsex509Cert(certBytes)
		require.NoError(t, err)
		switch keyAlgorithm {
		case cryptogen.MLDSA87:
			publicKey, ok := cert.PublicKey.(*mldsa.PublicKey)
			require.Truef(t, ok, "party %d has a certificate with a %T key", party, cert.PublicKey)
			require.Equal(t, mldsa.MLDSA87(), publicKey.Parameters())
		case cryptogen.ECDSA:
			require.Equalf(t, x509.ECDSA, cert.PublicKeyAlgorithm, "party %d has a certificate with a %s key",
				party, cert.PublicKeyAlgorithm)
		case cryptogen.ED25519:
			require.Equalf(t, x509.Ed25519, cert.PublicKeyAlgorithm, "party %d has a certificate with a %s key",
				party, cert.PublicKeyAlgorithm)
		default:
			require.Failf(t, "unexpected key algorithm", "%s", keyAlgorithm)
		}
	}
}
