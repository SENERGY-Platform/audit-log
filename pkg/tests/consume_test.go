/*
 * Copyright 2026 InfAI (CC SES)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package tests

import (
	"context"
	"testing"
	"time"

	service_kafka "github.com/SENERGY-Platform/service-commons/pkg/kafka"

	"github.com/SENERGY-Platform/audit-log/pkg/consumer"
	"github.com/SENERGY-Platform/audit-log/pkg/database"
	"github.com/SENERGY-Platform/audit-log/pkg/model"
)

func TestConsumeResourceCreateUpdateDelete(t *testing.T) {
	skipShort(t)
	id := newId("device")
	t0 := time.Now().Add(-time.Hour).Truncate(time.Millisecond)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(env.produce("devices", id, map[string]any{"command": "PUT", "id": id, "device": map[string]any{"id": id, "name": "one", "owner_id": "owner-1"}, "audit": audit("u1", t0, "req-1")}))
	must(env.produce("devices", id, map[string]any{"command": "PUT", "id": id, "device": map[string]any{"id": id, "name": "two", "owner_id": "owner-1"},
		"previous": map[string]any{"id": id, "name": "one", "owner_id": "owner-1"}, "audit": audit("u2", t0.Add(time.Second), "req-2")}))
	must(env.produce("devices", id, map[string]any{"command": "DELETE", "id": id, "previous": map[string]any{"id": id, "name": "two", "owner_id": "owner-1"},
		"audit": audit("u2", t0.Add(2*time.Second), "req-3")}))

	entries := waitForEntries(t, id, 3)
	// newest first
	del, upd, create := entries[0], entries[1], entries[2]
	if create.Action != model.ActionCreate || create.Previous != nil || create.Current["name"] != "one" || create.RequestId != "req-1" || create.Actor.Id != "u1" || create.OwnerId != "owner-1" {
		t.Errorf("%#v", create)
	}
	if upd.Action != model.ActionUpdate || upd.Previous["name"] != "one" || upd.Current["name"] != "two" {
		t.Errorf("%#v", upd)
	}
	if del.Action != model.ActionDelete || del.Current != nil || del.Previous["name"] != "two" || del.OwnerId != "owner-1" {
		t.Errorf("%#v", del)
	}
	if !create.Time.Equal(t0) || create.Source.Topic != "devices" || create.Resource != (model.Resource{Type: "device", Id: id}) || create.Cause != model.CauseDirect {
		t.Errorf("%#v", create)
	}
	if create.ReceivedAt.IsZero() {
		t.Error("received_at is not set")
	}
}

func TestConsumeRights(t *testing.T) {
	skipShort(t)
	id := newId("hub")
	rights := func(user string) map[string]any {
		return map[string]any{"user_rights": map[string]any{user: map[string]any{"read": true, "write": false, "administrate": false, "execute": false}}}
	}
	if err := env.produce("hubs", id+"/rights", map[string]any{"command": "RIGHTS", "id": id, "rights": rights("u2"), "previous": rights("u1"), "audit": audit("u1", time.Now(), "req-r")}); err != nil {
		t.Fatal(err)
	}
	e := waitForEntries(t, id, 1)[0]
	if e.Action != model.ActionRights || e.Resource != (model.Resource{Type: "hub", Id: id}) || e.Current["user_rights"] == nil || e.Previous["user_rights"] == nil {
		t.Errorf("%#v", e)
	}
}

func TestConsumeCascade(t *testing.T) {
	skipShort(t)
	id := newId("group")
	a := audit("u1", time.Now(), "req-c")
	a["cause"] = "cascade"
	if err := env.produce("device-groups", id, map[string]any{"command": "PUT", "id": id, "device_group": map[string]any{"id": id}, "previous": map[string]any{"id": id}, "audit": a}); err != nil {
		t.Fatal(err)
	}
	if e := waitForEntries(t, id, 1)[0]; e.Cause != model.CauseCascade {
		t.Errorf("%#v", e)
	}
}

func TestConsumeResync(t *testing.T) {
	skipShort(t)
	id := newId("group")
	a := audit("u1", time.Now(), "req-s")
	a["cause"] = "resync"
	if err := env.produce("device-groups", id, map[string]any{"command": "PUT", "id": id, "device_group": map[string]any{"id": id}, "audit": a}); err != nil {
		t.Fatal(err)
	}
	if e := waitForEntries(t, id, 1)[0]; e.Cause != model.CauseResync || e.Action != model.ActionResync || e.Previous != nil {
		t.Errorf("%#v", e)
	}
}

func TestConsumeDeviceCommand(t *testing.T) {
	skipShort(t)
	id := newId("device")
	if err := env.produce("device-command-executions", id, map[string]any{
		"command": "EXECUTE", "id": newId("task"),
		"execution": map[string]any{"device_id": id, "service_id": "s1", "function_id": "f1", "aspect_ids": []string{"a1"}, "characteristic_id": "c1", "input": 1234.5,
			"result": map[string]any{"code": 200, "value": []any{1}, "message": ""}},
		"previous": map[string]any{"service_id": "s2", "time": "2026-12-10T08:00:00Z", "value": map[string]any{"energy": 1230.1}},
		"audit":    audit("u1", time.Now(), "req-e"),
	}); err != nil {
		t.Fatal(err)
	}
	e := waitForEntries(t, id, 1)[0]
	if e.Action != model.ActionCommand || e.Resource.Type != "device" || e.Result == nil || e.Result.Code != 200 || e.Details["function_id"] != "f1" || e.Details["input"] != 1234.5 {
		t.Errorf("%#v", e)
	}
	if e.Previous["service_id"] != "s2" || e.Current != nil {
		t.Errorf("%#v", e)
	}
}

func TestConsumeApply(t *testing.T) {
	skipShort(t)
	job := newId("job")
	if err := env.produce("meter-extractor-applies", job, map[string]any{
		"command": "APPLY", "id": newId("run"),
		"apply":    map[string]any{"job_id": job, "document": "a.pdf", "values": []any{map[string]any{"device_id": "d1", "value": 1234.5}}},
		"previous": map[string]any{"values": []any{map[string]any{"device_id": "d1", "value": 1230.1}}},
		"audit":    audit("u1", time.Now(), "req-a"),
	}); err != nil {
		t.Fatal(err)
	}
	e := waitForEntries(t, job, 1)[0]
	if e.Action != model.ActionApply || e.Resource.Type != model.ResourceTypeMeterExtractorJob || e.OwnerId != "u1" || e.Details["document"] != "a.pdf" || e.Previous["values"] == nil {
		t.Errorf("%#v", e)
	}
}

func TestConsumeMessageWithoutAudit(t *testing.T) {
	skipShort(t)
	id := newId("aspect")
	before := time.Now().Add(-time.Minute)
	if err := env.produce("aspects", id, map[string]any{"command": "PUT", "id": id, "aspect": map[string]any{"id": id, "name": "x"}}); err != nil {
		t.Fatal(err)
	}
	e := waitForEntries(t, id, 1)[0]
	if e.Actor.Type != "unknown" || e.Actor.Id != "" || e.Cause != model.CauseDirect || e.Time.Before(before) || e.Time.After(time.Now().Add(time.Minute)) {
		t.Errorf("%#v", e)
	}
}

func TestUnmappableMessageDoesNotBlockTheTopic(t *testing.T) {
	skipShort(t)
	id := newId("loc")
	if err := env.produce("locations", "bad", map[string]any{"command": "EXECUTE", "id": "x"}); err != nil {
		t.Fatal(err)
	}
	if err := env.produce("locations", id, map[string]any{"command": "PUT", "id": id, "location": map[string]any{"id": id}}); err != nil {
		t.Fatal(err)
	}
	waitForEntries(t, id, 1)
}

// A redelivered message (same topic, partition and offset) must not create a second entry.
func TestRedeliveryIsStoredOnce(t *testing.T) {
	skipShort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	config := env.config
	config.MongoDatabase = "redelivery_test"
	db, err := database.New(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Disconnect()
	if err = db.EnsureIndexes(ctx, 0); err != nil {
		t.Fatal(err)
	}
	handle := consumer.Handler(ctx, config.GetLogger(), db)
	message := service_kafka.Message{
		Topic: "devices", Partition: 3, Offset: 42, Key: []byte("d1"), Time: time.Now(),
		Value: []byte(`{"command":"PUT","id":"d1","device":{"id":"d1"}}`),
	}
	for i := 0; i < 3; i++ {
		if err = handle(message); err != nil {
			t.Fatalf("delivery %d: %v", i, err)
		}
	}
	count, err := db.Count(ctx, model.Query{ResourceId: "d1"})
	if err != nil || count != 1 {
		t.Errorf("expected 1 entry, got %v (%v)", count, err)
	}
	// another offset is another entry
	message.Offset = 43
	if err = handle(message); err != nil {
		t.Fatal(err)
	}
	if count, _ = db.Count(ctx, model.Query{ResourceId: "d1"}); count != 2 {
		t.Errorf("expected 2 entries, got %v", count)
	}
}
