package handler

import (
	"fmt"
	"net/http"
	"testing"
	"time"
)

func TestCreateLicenseEmailIsOptional(t *testing.T) {
	f := newAPIFixture(t)
	h := &AdminHandler{Store: f.s}

	var queuedBefore int
	if err := f.s.DB.NewRaw("SELECT count(*) FROM email_queue WHERE to_addr = ''").Scan(f.ctx, &queuedBefore); err != nil {
		t.Fatalf("count empty-recipient queue rows: %v", err)
	}

	cases := map[string]string{
		"missing": fmt.Sprintf(`{"product_id":%q,"plan_id":%q}`, f.prodA.ID, f.planA.ID),
		"empty":   fmt.Sprintf(`{"product_id":%q,"plan_id":%q,"email":""}`, f.prodA.ID, f.planA.ID),
		"blank":   fmt.Sprintf(`{"product_id":%q,"plan_id":%q,"email":"   "}`, f.prodA.ID, f.planA.ID),
		"null":    fmt.Sprintf(`{"product_id":%q,"plan_id":%q,"email":null}`, f.prodA.ID, f.planA.ID),
	}
	created := make([]string, 0, len(cases))
	for name, body := range cases {
		code, out := f.call(h.CreateLicense, http.MethodPost, "/admin/licenses", body, nil)
		if code != http.StatusCreated {
			t.Fatalf("%s email: create = %d %v, want 201", name, code, out)
		}
		data, _ := out["data"].(map[string]any)
		if email, ok := data["email"]; !ok || email != "" {
			t.Fatalf("%s email: response email = %#v (present=%v), want empty string", name, email, ok)
		}
		id, _ := data["id"].(string)
		if id == "" {
			t.Fatalf("%s email: response has no license id: %v", name, data)
		}
		created = append(created, id)
		var stored string
		if err := f.s.DB.NewRaw("SELECT email FROM licenses WHERE id = ?", id).Scan(f.ctx, &stored); err != nil {
			t.Fatalf("%s email: read stored email: %v", name, err)
		}
		if stored != "" {
			t.Fatalf("%s email: stored = %q, want empty string", name, stored)
		}
	}

	invalid := fmt.Sprintf(`{"product_id":%q,"plan_id":%q,"email":"not-an-email"}`, f.prodA.ID, f.planA.ID)
	if code, out := f.call(h.CreateLicense, http.MethodPost, "/admin/licenses", invalid, nil); code != http.StatusBadRequest {
		t.Fatalf("invalid email create = %d %v, want 400", code, out)
	}

	var queuedAfter int
	if err := f.s.DB.NewRaw("SELECT count(*) FROM email_queue WHERE to_addr = ''").Scan(f.ctx, &queuedAfter); err != nil {
		t.Fatalf("count empty-recipient queue rows: %v", err)
	}
	if queuedAfter != queuedBefore {
		t.Fatalf("email-less licenses queued %d empty-recipient mails, want 0", queuedAfter-queuedBefore)
	}

	// Audit writes are asynchronous, so wait for each created licence to
	// become visible rather than assuming the handler waited for them.
	for _, id := range created {
		var auditCount int
		deadline := time.Now().Add(time.Second)
		for {
			if err := f.s.DB.NewRaw(
				"SELECT count(*) FROM audit_logs WHERE entity = 'license' AND entity_id = ? AND action = 'created'", id,
			).Scan(f.ctx, &auditCount); err != nil {
				t.Fatalf("read created audit for %s: %v", id, err)
			}
			if auditCount == 1 || time.Now().After(deadline) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if auditCount != 1 {
			t.Fatalf("created audit for %s = %d, want 1", id, auditCount)
		}
	}
}
