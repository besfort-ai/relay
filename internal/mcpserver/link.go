// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: Apache-2.0

package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/besfort-ai/relay/internal/audit"
	"github.com/besfort-ai/relay/internal/guard"
	"github.com/besfort-ai/relay/pkg/link"
)

// maxLinkResult leaves room for the notice about removed texts.
const maxLinkResult = link.MaxResult / 2

// Link returns the tools in the form a relay tells them to a Besfort server.
func (ts *Tools) Link() ([]link.Tool, error) {
	var out []link.Tool
	for _, t := range ts.list {
		schema, err := json.Marshal(t.InputSchema)
		if err != nil {
			return nil, fmt.Errorf("mcpserver: %s: %w", t.Name, err)
		}
		out = append(out, link.Tool{Name: t.Name, Title: t.Title, Description: t.Description, Access: t.Access.String(), InputSchema: schema})
	}
	return out, nil
}

// RunLink does a call that came from a Besfort server, with the same steps as a local
// one. It fits [link.Relay.Run].
func (ts *Tools) RunLink(ctx context.Context, c link.Call) link.Result {
	for _, t := range ts.list {
		if t.Name == c.Tool {
			texts, failed := ts.call(ctx, t, c.Args, who(c), min(ts.opts.MaxResultBytes, maxLinkResult))
			return link.Result{Texts: texts, Failed: failed}
		}
	}
	ts.RefusedLink(c, link.ErrUnknownTool)
	return link.Result{Texts: []string{"This relay has no such tool."}, Failed: true}
}

// RefusedLink writes the audit line for a call from a server that no tool gets to see. It fits
// [link.Relay.Refused].
func (ts *Tools) RefusedLink(c link.Call, why error) {
	ev := who(c)
	ev.RelayVersion, ev.Tool = ts.opts.Version, guard.Cut(c.Tool, 120)
	for _, t := range ts.list {
		if t.Name == c.Tool {
			ev.Access = t.Access.String()
		}
	}
	ev.Decision, ev.Reason, ev.Outcome = audit.Denied, why.Error(), audit.Failed
	switch {
	case errors.Is(why, link.ErrCanceled):
		ev.Reason, ev.Outcome = "canceled before it started", audit.Canceled
	case errors.Is(why, link.ErrDisconnected):
		ev.Reason, ev.Outcome = "the connection ended before it started", audit.Canceled
	}
	if _, err := ts.opts.Audit.Append(ev); err != nil {
		ts.opts.Logger.Error("audit write failed", "tool", c.Tool, "err", err)
	}
}

// maxID is more than package link lets through, so an id is never cut.
const maxID = 1000

// who says who asks. The texts come from outside, so they are checked like the name of a
// local AI client.
func who(c link.Call) audit.Event {
	party := func(p link.Party) *audit.Party {
		return &audit.Party{ID: guard.Cut(p.ID, maxID), Name: guard.Cut(p.Name, 120)}
	}
	return audit.Event{Person: party(c.Person), Connection: party(c.Connection)}
}
