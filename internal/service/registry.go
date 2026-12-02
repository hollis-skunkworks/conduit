package service

import (
	"context"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/hollis-labs/tools/conduit/internal/registry"
)

// SnapshotLoader returns a Snapshot func that reads path and rereads it only
// when the file changes. A missing or unreadable file is no Registry view.
func SnapshotLoader(path string) func() *registry.Snapshot {
	var (
		mu    sync.Mutex
		mtime time.Time
		snap  *registry.Snapshot
	)
	return func() *registry.Snapshot {
		mu.Lock()
		defer mu.Unlock()
		if path == "" {
			return nil
		}
		fi, err := os.Stat(path)
		if err != nil {
			snap, mtime = nil, time.Time{}
			return nil
		}
		if !fi.ModTime().Equal(mtime) {
			s, err := registry.Load(path)
			if err != nil {
				s = nil
			}
			snap, mtime = s, fi.ModTime()
		}
		return snap
	}
}

// RegistrySummary describes a snapshot.
type RegistrySummary struct {
	Configured bool      `json:"configured"`
	File       string    `json:"file,omitempty"`
	FetchedAt  time.Time `json:"fetched_at,omitempty"`
	Stale      bool      `json:"stale"`
	Boundary   int64     `json:"boundary,omitempty"`
	Tools      int       `json:"tools"`
	Reviewed   int       `json:"reviewed"`
}

func summarize(file string, s *registry.Snapshot) RegistrySummary {
	out := RegistrySummary{File: file, Stale: true}
	if s == nil {
		return out
	}
	out.FetchedAt, out.Stale, out.Boundary, out.Tools = s.FetchedAt, s.Stale(time.Now()), s.Boundary, len(s.Entries)
	for _, e := range s.Entries {
		if e.Effective != nil {
			out.Reviewed++
		}
	}
	return out
}

// RefreshRegistry fetches the Registry snapshot and saves it for the hooks.
func (s *Service) RefreshRegistry(ctx context.Context) (RegistrySummary, error) {
	g := s.gateway()
	if g.Registry.URL == "" || g.SnapshotFile == "" {
		return RegistrySummary{}, errors.New("conduit.gateway.registry is not configured")
	}
	snap, err := g.Registry.Fetch(ctx)
	if err != nil {
		return RegistrySummary{}, err
	}
	if err := registry.Save(g.SnapshotFile, snap); err != nil {
		return RegistrySummary{}, err
	}
	sum := summarize(g.SnapshotFile, snap)
	sum.Configured = true
	return sum, nil
}

// RegistryStatus describes the snapshot the gateway is using.
func (s *Service) RegistryStatus() RegistrySummary {
	g := s.gateway()
	var snap *registry.Snapshot
	if g.Snapshot != nil {
		snap = g.Snapshot()
	}
	sum := summarize(g.SnapshotFile, snap)
	sum.Configured = g.Registry.URL != ""
	return sum
}

func (s *Service) window(now time.Time) (time.Time, time.Time) {
	w := s.gateway().ObserveWindow
	if w <= 0 {
		w = 7 * 24 * time.Hour
	}
	return now.Add(-w), now
}

// ObservationValues renders the observations the next publication would send.
func (s *Service) ObservationValues(now time.Time) ([]map[string]any, error) {
	from, to := s.window(now)
	aggs, err := s.Observations(from, to)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, a := range aggs {
		out = append(out, a.Observation(from, to, s.gateway().ObserveGateway))
	}
	return out, nil
}

// PublishConfigured publishes the configured window's observations.
func (s *Service) PublishConfigured(ctx context.Context, now time.Time) (PublishResult, error) {
	g := s.gateway()
	if g.Registry.URL == "" {
		return PublishResult{}, errors.New("conduit.gateway.registry is not configured")
	}
	from, to := s.window(now)
	return s.PublishObservations(ctx, g.Registry, from, to, g.ObserveGateway)
}

// RunRegistryLoop refreshes the snapshot every minute and, when observations
// are on, publishes them every 15 minutes, until ctx ends. logf reports failures.
func (s *Service) RunRegistryLoop(ctx context.Context, logf func(string, ...any)) {
	g := s.gateway()
	if g.Registry.URL == "" {
		return
	}
	refresh := time.NewTicker(time.Minute)
	defer refresh.Stop()
	observe := time.NewTicker(15 * time.Minute)
	defer observe.Stop()
	do := func() {
		if _, err := s.RefreshRegistry(ctx); err != nil {
			logf("conduit: registry snapshot refresh failed: %v", err)
		}
		// this machine's hook failures, into the table the reports and pull sources read
		s.ImportHookFailureLog()
	}
	do()
	for {
		select {
		case <-ctx.Done():
			return
		case <-refresh.C:
			do()
		case <-observe.C:
			if !g.Observe {
				continue
			}
			res, err := s.PublishConfigured(ctx, time.Now())
			if err != nil {
				logf("conduit: registry observations failed: %v", err)
			} else if len(res.Failed) > 0 {
				logf("conduit: registry observations: %d sent, %d unknown tools, %d failed (first: %s)", res.Sent, len(res.Unknown), len(res.Failed), res.Failed[0])
			}
		}
	}
}
