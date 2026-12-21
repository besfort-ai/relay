// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: Apache-2.0

package sdk_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/besfort-ai/relay/pkg/sdk"
)

type args struct {
	Device string `json:"device,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

func TestNewTool(t *testing.T) {
	tool, err := sdk.NewTool("demo_tool", "Demo", "demo", sdk.Read, func(_ context.Context, a args) (any, error) {
		return a.Limit, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := tool.Call(context.Background(), json.RawMessage(`{"limit":7}`)); err != nil || out != 7 {
		t.Fatalf("call = %v, %v", out, err)
	}
	if _, err := tool.Call(context.Background(), nil); err != nil {
		t.Fatalf("empty args: %v", err)
	}
	for _, bad := range []string{`{"limit":"x"}`, `{"other":1}`, `[1]`, `{`} {
		_, err := tool.Call(context.Background(), json.RawMessage(bad))
		var ae *sdk.ArgError
		if !errors.As(err, &ae) {
			t.Errorf("%s: err = %v, want ArgError", bad, err)
		}
	}
}

func TestToolChecks(t *testing.T) {
	run := func(context.Context, args) (any, error) { return nil, nil }
	if _, err := sdk.NewTool("Bad-Name", "", "", sdk.Read, run); err == nil {
		t.Error("bad name accepted")
	}
	if _, err := sdk.NewTool("no_access", "", "", 0, run); err == nil {
		t.Error("missing access accepted")
	}
	if _, err := sdk.NewTool("scalar", "", "", sdk.Read, func(context.Context, int) (any, error) { return nil, nil }); err == nil {
		t.Error("non-object arguments accepted")
	}
}
