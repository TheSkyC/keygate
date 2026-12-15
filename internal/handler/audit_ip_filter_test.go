package handler

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/tabloy/keygate/internal/model"
)

func TestListAuditLogsFiltersByNormalizedIP(t *testing.T) {
	f := newAPIFixture(t)
	h := &AdminHandler{Store: f.s}

	code, out := f.call(h.ListAuditLogs, http.MethodGet, "/admin/audit-logs?ip=not-an-ip", "", nil)
	if code != http.StatusBadRequest || errCode(out) != "INVALID_IP" {
		t.Fatalf("invalid audit IP filter = %d %v, want 400 INVALID_IP", code, out)
	}

	entityID := fmt.Sprintf("handler-ip-filter-%d", time.Now().UnixNano())
	f.s.Audit(f.ctx, &model.AuditLog{
		Entity: "license", EntityID: entityID, Action: "ip_policy_updated",
		ActorType: "admin", IPAddress: "2001:db8::1",
	})

	target := "/admin/audit-logs?entity_id=" + entityID + "&ip=2001:0db8:0:0:0:0:0:1"
	for range 50 {
		code, out = f.call(h.ListAuditLogs, http.MethodGet, target, "", nil)
		if code != http.StatusOK {
			t.Fatalf("audit IP filter = %d %v", code, out)
		}
		rows, _ := out["data"].(map[string]any)["audit_logs"].([]any)
		total, _ := out["data"].(map[string]any)["total"].(float64)
		if total == 1 && len(rows) == 1 {
			row := rows[0].(map[string]any)
			if row["ip_address"] != "2001:db8::1" {
				t.Fatalf("audit row IP = %v, want 2001:db8::1", row["ip_address"])
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("audit IP filter never returned the recorded row: %v", out)
}
