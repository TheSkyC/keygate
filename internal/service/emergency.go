package service

import (
	"context"
	"log/slog"
	"math"
	"sync"
	"time"

	"github.com/tabloy/keygate/internal/store"
	"github.com/tabloy/keygate/pkg/apperr"
)

// EmergencyService keeps an in-process, read-mostly snapshot of active
// emergency switches. A refresh failure keeps the last valid snapshot;
// before the first successful load the control plane stays open rather
// than turning a database/control-plane failure into a site-wide outage.
type EmergencyService struct {
	store           *store.Store
	logger          *slog.Logger
	refreshInterval time.Duration

	refreshMu sync.Mutex
	mu        sync.RWMutex
	active    map[string]time.Time
	loadedAt  time.Time
}

func NewEmergencyService(s *store.Store, logger *slog.Logger) *EmergencyService {
	return &EmergencyService{
		store: s, logger: logger, refreshInterval: 2 * time.Second,
		active: make(map[string]time.Time),
	}
}

// Refresh reloads the active snapshot from PostgreSQL. The previous
// snapshot remains in use if the query fails.
func (s *EmergencyService) Refresh(ctx context.Context) error {
	if s == nil || s.store == nil {
		return nil
	}
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	rows, err := s.store.ActiveEmergencySwitches(ctx, time.Now().UTC())
	if err != nil {
		return err
	}
	next := make(map[string]time.Time, len(rows))
	for _, row := range rows {
		if row == nil {
			continue
		}
		if exp, ok := next[row.Operation]; !ok || row.ExpiresAt.After(exp) {
			next[row.Operation] = row.ExpiresAt
		}
	}
	s.mu.Lock()
	s.active = next
	s.loadedAt = time.Now().UTC()
	s.mu.Unlock()
	return nil
}

// Active reports whether an operation is paused and, if so, a
// user-facing retry hint in seconds. It never performs a database read
// on the request path.
func (s *EmergencyService) Active(operation string) (bool, int) {
	if s == nil {
		return false, 0
	}
	s.mu.RLock()
	expiresAt, ok := s.active[operation]
	s.mu.RUnlock()
	if !ok {
		return false, 0
	}
	now := time.Now().UTC()
	if !now.Before(expiresAt) {
		return false, 0
	}
	retry := int(math.Ceil(expiresAt.Sub(now).Seconds()))
	if retry < 1 {
		retry = 1
	}
	return true, retry
}

// Start refreshes immediately and then periodically until ctx ends.
func (s *EmergencyService) Start(ctx context.Context) {
	if s == nil {
		return
	}
	if err := s.Refresh(ctx); err != nil && s.logger != nil {
		s.logger.Warn("emergency switch initial load failed; staying open", "error", err)
	}
	ticker := time.NewTicker(s.refreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.Refresh(ctx); err != nil && s.logger != nil {
				s.logger.Warn("emergency switch refresh failed; keeping previous snapshot", "error", err)
			}
		}
	}
}

// emergencyPausedError is the stable public refusal for an explicitly
// paused operation. It carries only a retry hint, never the admin reason.
func emergencyPausedError(retryAfter int) *apperr.AppError {
	if retryAfter < 1 {
		retryAfter = 1
	}
	return apperr.WithDetails(
		apperr.New(503, "SERVICE_PAUSED", "this operation is temporarily unavailable"),
		map[string]any{"retry_after": retryAfter},
	)
}
