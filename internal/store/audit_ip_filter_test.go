package store_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/tabloy/keygate/internal/model"
)

func TestListAuditLogsFiltersByIP(t *testing.T) {
	s := setupTestDB(t)
	defer s.Close()
	ctx := context.Background()
	entityID := fmt.Sprintf("ip-filter-%d", time.Now().UnixNano())
	for _, ip := range []string{"203.0.113.10", "2001:db8::1", "203.0.113.11"} {
		s.Audit(ctx, &model.AuditLog{
			Entity: "license", EntityID: entityID, Action: "updated",
			ActorType: "test", IPAddress: ip,
		})
	}

	for range 50 {
		if _, total, err := s.ListAuditLogs(ctx, "", entityID, "", "", 0, 50); err == nil && total == 3 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	logs, total, err := s.ListAuditLogs(ctx, "", entityID, "", "203.0.113.10", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(logs) != 1 || logs[0].IPAddress != "203.0.113.10" {
		t.Fatalf("IPv4 audit filter = total %d rows %+v", total, logs)
	}

	logs, total, err = s.ListAuditLogs(ctx, "", entityID, "", "2001:db8::1", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(logs) != 1 || logs[0].IPAddress != "2001:db8::1" {
		t.Fatalf("IPv6 audit filter = total %d rows %+v", total, logs)
	}

	if _, total, err = s.ListAuditLogs(ctx, "", entityID, "", "", 0, 50); err != nil || total != 3 {
		t.Fatalf("unfiltered audit rows = total %d err %v, want 3", total, err)
	}
}
