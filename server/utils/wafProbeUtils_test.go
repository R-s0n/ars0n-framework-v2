package utils

import (
	"encoding/json"
	"reflect"
	"testing"
)

// A limit of requests that is split between the endpoints is too low for every one of them. The probe then
// could not start with its own default settings and two endpoints.
func TestEveryEndpointOfAProbeRunGetsTheFullRequestLimit(t *testing.T) {
	ctx := wildcardTestDB(t)
	target := targetWithHTTP(t, ctx, testTargetHTTP)
	settings := json.RawMessage(`{"global":{"request_budget":900,"wall_clock_seconds":660,"trip_budget":4}}`)
	for _, tc := range []struct {
		endpoints int
		blocks    []int
	}{
		{1, []int{4}},
		{2, []int{2, 2}},
		{3, []int{2, 1, 1}},
		{6, []int{1, 1, 1, 1, 0, 0}},
	} {
		var blocks []int
		for i := 0; i < tc.endpoints; i++ {
			raw, err := resolveProbeConfigForRun(target, "https://www.example.com/", settings, i, tc.endpoints)
			if err != nil {
				t.Fatal(err)
			}
			var cfg struct {
				Global struct {
					Requests int `json:"request_budget"`
					Seconds  int `json:"wall_clock_seconds"`
					Blocks   int `json:"trip_budget"`
				} `json:"global"`
			}
			if err := json.Unmarshal(raw, &cfg); err != nil {
				t.Fatal(err)
			}
			if cfg.Global.Requests != 900 || cfg.Global.Seconds != 660 {
				t.Errorf("endpoint %d of %d gets %d requests and %d seconds", i+1, tc.endpoints, cfg.Global.Requests, cfg.Global.Seconds)
			}
			blocks = append(blocks, cfg.Global.Blocks)
		}
		if !reflect.DeepEqual(blocks, tc.blocks) {
			t.Errorf("%d endpoints share the deliberate blocks as %v, want %v", tc.endpoints, blocks, tc.blocks)
		}
	}
}
