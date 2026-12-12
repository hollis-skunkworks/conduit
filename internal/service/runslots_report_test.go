package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/gatecrasher"
	"github.com/hollis-labs/tools/conduit/internal/store"
)

// A fake Gatecrasher that hands out one purge order and keeps every report.
type runSlotGate struct {
	mu      sync.Mutex
	reports []gatecrasher.RunSlotReport
	orders  []gatecrasher.PurgeOrder
	auth    []string
}

func (g *runSlotGate) server(t *testing.T) gatecrasher.Client {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+gatecrasher.PathRunSlotsReport, func(w http.ResponseWriter, r *http.Request) {
		var rep gatecrasher.RunSlotReport
		if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		g.mu.Lock()
		g.reports = append(g.reports, rep)
		g.auth = append(g.auth, r.Header.Get("Authorization"))
		ans := gatecrasher.RunSlotAnswer{Purges: g.orders}
		g.orders = nil
		g.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ans)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	key := filepath.Join(t.TempDir(), "gc.key")
	if err := os.WriteFile(key, []byte("producer-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return gatecrasher.Client{URL: srv.URL, KeyFile: key, Source: "conduit", OwnerSub: "usr_owner"}
}

func TestReportRunSlotsAppliesGatecrasherPurges(t *testing.T) {
	g := &runSlotGate{}
	gc := g.server(t)
	s := newSvc(t, WithGateway(GatewayConfig{Gate: gc, Node: "test-node"}), WithMaxActive(7), WithApprovalTTL(24*time.Hour))
	now := time.Now()
	seedRun(t, s, "0000000001-aaaaaa", store.StatePending, "agent-a", now.Add(-time.Hour))
	seedRun(t, s, "0000000002-bbbbbb", store.StatePending, "agent-b", now.Add(-time.Minute))
	seedRun(t, s, "0000000003-cccccc", store.StateDone, "agent-a", now.Add(-time.Minute))
	secret := &store.Run{ID: "0000000004-dddddd", Principal: "agent-b", Command: "sshpass -p s3cretvalue ssh box", State: store.StateApproved, CreatedAt: now, ApprovedAt: now}
	if err := s.store.InsertRun(secret); err != nil {
		t.Fatal(err)
	}
	g.orders = []gatecrasher.PurgeOrder{
		{ID: "prg_1", RunIDs: []string{"0000000001-aaaaaa"}, By: "gatecrasher:usr_owner"},
		{ID: "prg_2", RunIDs: []string{"0000"}, By: "gatecrasher:usr_owner"}, // a prefix is refused
		{ID: "prg_3", AllPending: true, Principal: "agent-b", By: "bad by\nline"},
	}

	res, err := s.ReportRunSlots(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	if res.Node != "test-node" || res.Orders != 3 || res.Purged != 2 || res.Active != 1 {
		t.Fatalf("result %+v", res)
	}
	if len(g.reports) != 2 {
		t.Fatalf("%d reports, want 2 (the snapshot, then the results)", len(g.reports))
	}
	first, second := g.reports[0], g.reports[1]
	if g.auth[0] != "Bearer producer-key" {
		t.Errorf("auth %q", g.auth[0])
	}
	if first.Node != "test-node" || first.MaxActive != 7 || len(first.Runs) != 3 || len(first.Results) != 0 {
		t.Fatalf("first report %+v", first)
	}
	if first.Runs[0].ID != "0000000001-aaaaaa" || first.Runs[0].Principal != "agent-a" || first.Runs[0].State != store.StatePending {
		t.Errorf("oldest run first: %+v", first.Runs[0])
	}
	for _, r := range first.Runs {
		if strings.Contains(r.Command, "s3cretvalue") {
			t.Errorf("command not redacted: %q", r.Command)
		}
	}
	if len(second.Runs) != 1 || second.Runs[0].ID != "0000000004-dddddd" {
		t.Errorf("runs left %+v", second.Runs)
	}
	got := map[string]gatecrasher.PurgeResult{}
	for _, r := range second.Results {
		got[r.ID] = r
	}
	if r := got["prg_1"]; len(r.Purged) != 1 || r.Error != "" {
		t.Errorf("prg_1 %+v", r)
	}
	if r := got["prg_2"]; r.Error == "" || len(r.Purged) != 0 {
		t.Errorf("prg_2 %+v", r)
	}
	if r := got["prg_3"]; len(r.Purged) != 1 || r.Purged[0] != "0000000002-bbbbbb" {
		t.Errorf("prg_3 %+v", r)
	}
	if r, _ := s.store.GetRun("0000000001-aaaaaa"); r.State != store.StateCancelled || r.Approval != "purged:gatecrasher:usr_owner" {
		t.Errorf("purged run %s %q", r.State, r.Approval)
	}
	if r, _ := s.store.GetRun("0000000002-bbbbbb"); r.Approval != "purged:gatecrasher" {
		t.Errorf("an unusable by falls back to gatecrasher: %q", r.Approval)
	}
	if r, _ := s.store.GetRun("0000000004-dddddd"); r.State != store.StateApproved {
		t.Errorf("approved run of agent-b touched by all-pending: %s", r.State)
	}

	// No orders: one report only.
	if _, err := s.ReportRunSlots(context.Background(), now); err != nil || len(g.reports) != 3 {
		t.Fatalf("%v, %d reports", err, len(g.reports))
	}
}

func TestReportRunSlotsNeedsGatecrasher(t *testing.T) {
	s := newSvc(t)
	if _, err := s.ReportRunSlots(context.Background(), time.Now()); err == nil {
		t.Fatal("reported without Gatecrasher")
	}
}

func TestSyncReportsRunSlots(t *testing.T) {
	g := &runSlotGate{}
	gc := g.server(t)
	ingest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(ingest.Close)
	key := filepath.Join(t.TempDir(), "ingest.key")
	if err := os.WriteFile(key, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newSvc(t, WithGateway(GatewayConfig{Gate: gc, Binary: "/c", Forward: &Forwarder{URL: ingest.URL, KeyFile: key, Node: "test-laptop"}}))
	res, err := s.Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.RunSlots == nil || res.RunSlots.Node != "test-laptop" || res.RunSlots.Error != "" {
		t.Fatalf("run slots %+v", res.RunSlots)
	}
	if len(g.reports) != 1 || g.reports[0].Node != "test-laptop" {
		t.Fatalf("reports %+v", g.reports)
	}
}
