package main

import (
	"path/filepath"
	"testing"

	"github.com/ma-guo/ec-recorder/internal/app"
	"github.com/ma-guo/ec-recorder/internal/model"
)

func TestSeedMockFlows(t *testing.T) {
	a, err := app.New(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	r := &Recorder{app: a}

	st := r.SeedMockFlows(100000)
	if st.Total != 100000 {
		t.Fatalf("total = %d", st.Total)
	}
	res := r.ListFlows(model.FlowQuery{Limit: 200})
	if res.Total != 100000 || len(res.Items) != 200 {
		t.Fatalf("list = total %d, items %d", res.Total, len(res.Items))
	}
	if res.Items[0].ID != 100000 {
		t.Errorf("newest id = %d", res.Items[0].ID)
	}
}
