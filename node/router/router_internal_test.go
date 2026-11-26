/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package router

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Scenario:
//  1. Create a draining router and a client feedback with room for 10 responses, and fill it.
//  2. Keep queueing a response whenever there is room, as a client that keeps sending causes.
//  3. Send the client's responses slowly, and expect the stream to end with UNAVAILABLE.
func TestSendResponsesEndsTheStreamOnDrainWhileResponsesKeepArriving(t *testing.T) {
	draining := make(chan struct{})
	close(draining)
	feedback, _ := newTestClientFeedback(t, 10, nil, draining)
	r := &Router{drainChan: draining, metrics: feedback.metrics, logger: feedback.logger}
	for range 10 {
		feedback.reply(Response{})
	}

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				feedback.reply(Response{})
			}
		}
	}()

	ended := make(chan error, 1)
	go func() {
		ended <- r.sendResponses(context.Background(), feedback, make(chan error), func(*Response) error {
			time.Sleep(time.Millisecond)
			return nil
		})
	}()

	select {
	case err := <-ended:
		require.Equal(t, codes.Unavailable, status.Code(err))
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the stream did not end while responses kept arriving")
	}
}

// Scenario:
//  1. Create a router and a client feedback holding three error responses.
//  2. Send the client's responses with a send that fails.
//  3. Expect all three to be counted as rejected: the one whose send failed, and the two left unsent.
func TestSendResponsesCountsTheResponsesLeftUnsentAfterASendFails(t *testing.T) {
	feedback, read := newTestClientFeedback(t, 3, nil, nil)
	r := &Router{drainChan: make(chan struct{}), metrics: feedback.metrics, logger: feedback.logger}
	for range 3 {
		feedback.reply(Response{err: errors.New("server error: batcher unreachable")})
	}

	sendErr := errors.New("stream broken")
	err := r.sendResponses(context.Background(), feedback, make(chan error), func(*Response) error {
		return sendErr
	})

	require.ErrorIs(t, err, sendErr)
	require.Equal(t, float64(3), read(r.metrics.rejectedTxsWithCode500))
}
