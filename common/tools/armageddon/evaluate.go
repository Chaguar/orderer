/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package armageddon

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	"github.com/hyperledger/fabric-x-common/protoutil"
	"github.com/hyperledger/fabric-x-orderer/common/types"
	"github.com/hyperledger/fabric-x-orderer/node/comm"
	"github.com/hyperledger/fabric-x-orderer/node/ledger"
	"github.com/hyperledger/fabric-x-orderer/testutil/tx"
	"github.com/pkg/errors"
)

// EvalOptions configures an evaluation: a sweep of fixed, open-loop send rates,
// each measured at the assembler of one party.
type EvalOptions struct {
	UserConfig *UserConfig
	Party      types.PartyID                   // the assembler to measure at (the real party)
	Rates      []int                           // txs per second, one step per rate
	Duration   time.Duration                   // how long to send at each rate
	Drain      time.Duration                   // extra time to wait for a step's txs after sending ends
	TxSize     int                             // envelope size in bytes
	MinRatio   float64                         // a step is sustained if delivered TPS >= MinRatio * rate
	Out        io.Writer                       // where to print per-step results; nil for none
	Primaries  map[types.ShardID]types.PartyID // filled with the primaries seen in the delivered blocks
}

// EvalResult is the outcome of one rate step.
type EvalResult struct {
	Rate       int
	Sent       int
	Delivered  int
	Duplicates int
	// TPS is the delivered txs over the span from the first to the last delivery. When the orderer keeps up,
	// that span is about the send duration; when it falls behind, deliveries stretch out and TPS drops below the rate.
	TPS         float64
	P50, P99    time.Duration
	TermChanged bool
	Valid       bool
	Reason      string
}

type deliveredBlock struct {
	block *common.Block
	at    time.Time
}

// Evaluate runs the rate sweep. It stops at the first step that is not sustained.
func Evaluate(opts EvalOptions) ([]EvalResult, error) {
	if opts.MinRatio == 0 {
		opts.MinRatio = 0.95
	}
	if opts.Primaries == nil {
		opts.Primaries = map[types.ShardID]types.PartyID{}
	}

	session := make([]byte, 16)
	if _, err := rand.Read(session); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	blocks := make(chan deliveredBlock, 1000)
	pullErr := make(chan error, 1)
	go func() { pullErr <- pullFromAssembler(ctx, opts.UserConfig, opts.Party, blocks) }()

	client := NewBroadcastTxClient(opts.UserConfig)
	if err := client.InitStreams(); err != nil {
		return nil, err
	}
	defer client.Stop()
	for _, s := range client.streamsToRouters {
		go ReceiveResponseFromRouter(opts.UserConfig, s)
	}

	var results []EvalResult
	next := 0 // tx numbers are unique across steps
	for _, rate := range opts.Rates {
		res, err := evaluateStep(opts, rate, next, session, client, blocks, pullErr)
		if err != nil {
			return results, err
		}
		next += res.Sent
		results = append(results, res)
		if opts.Out != nil {
			fmt.Fprintf(opts.Out, "rate=%d sent=%d delivered=%d dup=%d tps=%.1f p50=%v p99=%v termChanged=%v valid=%v %s\n",
				res.Rate, res.Sent, res.Delivered, res.Duplicates, res.TPS, res.P50, res.P99, res.TermChanged,
				res.Valid, res.Reason)
		}
		if !res.Valid {
			break
		}
	}
	return results, nil
}

func evaluateStep(opts EvalOptions, rate, first int, session []byte, client *BroadcastTxClient,
	blocks <-chan deliveredBlock, pullErr <-chan error,
) (EvalResult, error) {
	res := EvalResult{Rate: rate, Sent: rate * int(opts.Duration.Seconds())}
	if res.Sent <= 0 {
		return res, errors.Errorf("rate %d over %v sends no transactions", rate, opts.Duration)
	}
	rl, err := NewRateLimiter(rate, 10*time.Millisecond, max(rate/100, 1))
	if err != nil {
		return res, err
	}

	go func() {
		defer rl.Stop()
		for i := first; i < first+res.Sent; i++ {
			if !rl.GetToken() {
				return
			}
			client.SendTxToAllRouters(tx.PrepareUnsignedEnvelope(i, opts.TxSize, session))
		}
	}()

	seen := make(map[uint64]bool, res.Sent)
	var latencies []time.Duration
	var firstAt, lastAt time.Time
	deadline := time.After(opts.Duration + opts.Drain)
	for len(seen) < res.Sent {
		select {
		case err := <-pullErr:
			return res, errors.Wrap(err, "pulling from assembler failed")
		case <-deadline:
			res.Reason = "timed out waiting for txs"
		case b := <-blocks:
			mine := 0
			for _, data := range b.block.GetData().GetData() {
				num, sent, ok := parseTx(data, session)
				if !ok || num < uint64(first) || num >= uint64(first+res.Sent) {
					continue
				}
				mine++
				if seen[num] {
					res.Duplicates++
					continue
				}
				seen[num] = true
				latencies = append(latencies, b.at.Sub(sent))
			}
			if mine > 0 {
				if firstAt.IsZero() {
					firstAt = b.at
				}
				lastAt = b.at
				res.TermChanged = recordPrimary(b.block, opts.Primaries) || res.TermChanged
			}
			continue
		}
		break
	}

	res.Delivered = len(seen)
	if res.Delivered > 0 {
		span := lastAt.Sub(firstAt)
		if span < opts.Duration/2 {
			// Deliveries came in very few blocks; fall back to the send duration.
			span = opts.Duration
		}
		res.TPS = float64(res.Delivered) / span.Seconds()
		slices.Sort(latencies)
		res.P50 = latencies[len(latencies)/2]
		res.P99 = latencies[len(latencies)*99/100]
	}
	switch {
	case res.Reason != "":
	case res.Duplicates > 0:
		res.Reason = "duplicate txs"
	case res.TermChanged:
		res.Reason = "a shard primary changed during the step"
	case res.TPS < opts.MinRatio*float64(rate):
		res.Reason = fmt.Sprintf("delivered %.1f tps, below %.0f%% of the rate", res.TPS, opts.MinRatio*100)
	}
	res.Valid = res.Reason == ""
	return res, nil
}

// parseTx returns the number and send time of a tx made by PrepareUnsignedEnvelope with this session.
func parseTx(envBytes []byte, session []byte) (uint64, time.Time, bool) {
	env, err := protoutil.UnmarshalEnvelope(envBytes)
	if err != nil {
		return 0, time.Time{}, false
	}
	data, err := tx.GetDataFromEnvelope(env)
	if err != nil || len(data) < 16+len(session) || !bytes.Equal(data[16:16+len(session)], session) {
		return 0, time.Time{}, false
	}
	return binary.BigEndian.Uint64(data[:8]), tx.ExtractTimestampFromTx(data), true
}

// recordPrimary records the block's shard primary and reports whether it differs from the one seen before.
func recordPrimary(block *common.Block, primaries map[types.ShardID]types.PartyID) bool {
	md := block.GetMetadata().GetMetadata()
	if len(md) <= int(common.BlockMetadataIndex_ORDERER) {
		return false
	}
	primary, shard, _, _, _, _, _, err := ledger.AssemblerBlockMetadataFromBytes(md[common.BlockMetadataIndex_ORDERER])
	if err != nil {
		return false
	}
	prev, seen := primaries[shard]
	primaries[shard] = primary
	return seen && prev != primary
}

func pullFromAssembler(ctx context.Context, uc *UserConfig, party types.PartyID, out chan<- deliveredBlock) error {
	if int(party) < 1 || int(party) > len(uc.AssemblerEndpoints) {
		return errors.Errorf("no assembler endpoint for party %d", party)
	}
	cc := comm.ClientConfig{
		KaOpts: comm.KeepaliveOptions{ClientInterval: time.Hour, ClientTimeout: time.Hour},
		SecOpts: comm.SecureOptions{
			Key:               uc.TLSPrivateKey,
			Certificate:       uc.TLSCertificate,
			RequireClientCert: uc.UseTLSAssembler == "mTLS",
			UseTLS:            uc.UseTLSAssembler != "none",
			ServerRootCAs:     uc.TLSCACerts,
		},
		DialTimeout: 5 * time.Second,
	}
	conn, err := cc.Dial(uc.AssemblerEndpoints[party-1])
	if err != nil {
		return err
	}
	defer conn.Close()
	stream, err := ab.NewAtomicBroadcastClient(conn).Deliver(ctx)
	if err != nil {
		return err
	}
	req, err := createDeliverRequestWithSeekInfo(uc, 0)
	if err != nil {
		return err
	}
	if err := stream.Send(req); err != nil {
		return err
	}
	for {
		resp, err := stream.Recv()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		block := resp.GetBlock()
		if block == nil {
			return errors.Errorf("unexpected deliver response: %v", resp)
		}
		select {
		case out <- deliveredBlock{block: block, at: time.Now()}:
		case <-ctx.Done():
			return nil
		}
	}
}

func evaluate(userConfigFile **os.File, party int, rates string, duration, drain time.Duration, txSize int) {
	uc, err := ReadUserConfig(userConfigFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading config: %s\n", err)
		os.Exit(1)
	}
	var parsed []int
	for _, r := range strings.Fields(rates) {
		v, err := strconv.Atoi(r)
		if err != nil || v <= 0 {
			fmt.Fprintf(os.Stderr, "invalid rate %q\n", r)
			os.Exit(1)
		}
		parsed = append(parsed, v)
	}
	results, err := Evaluate(EvalOptions{
		UserConfig: uc, Party: types.PartyID(party), Rates: parsed,
		Duration: duration, Drain: drain, TxSize: txSize, Out: os.Stdout,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Evaluation failed: %v\n", err)
		os.Exit(1)
	}
	best := 0
	for _, r := range results {
		if r.Valid {
			best = r.Rate
		}
	}
	fmt.Printf("max sustained rate: %d tps\n", best)
}
