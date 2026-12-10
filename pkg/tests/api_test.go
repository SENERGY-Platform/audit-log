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
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/SENERGY-Platform/audit-log/pkg/model"
)

func putDevice(t *testing.T, id string, actor string, owner string, at time.Time) {
	t.Helper()
	if err := env.produce("devices", id, map[string]any{"command": "PUT", "id": id, "device": map[string]any{"id": id, "owner_id": owner}, "audit": audit(actor, at, newId("req"))}); err != nil {
		t.Fatal(err)
	}
}

func deleteDevice(t *testing.T, id string, actor string, owner string, at time.Time) {
	t.Helper()
	if err := env.produce("devices", id, map[string]any{"command": "DELETE", "id": id, "previous": map[string]any{"id": id, "owner_id": owner}, "audit": audit(actor, at, newId("req"))}); err != nil {
		t.Fatal(err)
	}
}

func TestVisibility(t *testing.T) {
	skipShort(t)
	now := time.Now().Add(-time.Hour)
	readable, gone, job := newId("device"), newId("device"), newId("job")
	// readable: known to permissions-v2, only u1 may read it
	env.perms.set("devices", readable, "u1")
	putDevice(t, readable, "u1", "u1", now)
	// gone: created by u1, deleted by u3, permissions-v2 does not know it any more
	putDevice(t, gone, "u1", "u1", now)
	deleteDevice(t, gone, "u3", "u1", now.Add(time.Second))
	if err := env.produce("meter-extractor-applies", job, map[string]any{"command": "APPLY", "id": newId("run"),
		"apply": map[string]any{"job_id": job, "values": []any{}}, "audit": audit("u1", now, "r")}); err != nil {
		t.Fatal(err)
	}
	waitForEntries(t, readable, 1)
	waitForEntries(t, gone, 2)
	waitForEntries(t, job, 1)

	count := func(token string, id string) int { return len(entriesOf(t, token, id, nil).Entries) }
	tests := []struct {
		name  string
		token string
		want  map[string]int
	}{
		{"admin sees everything", env.keys.admin(), map[string]int{readable: 1, gone: 2, job: 1}},
		{"owner and reader sees own entries", env.keys.user("u1"), map[string]int{readable: 1, gone: 2, job: 1}},
		{"known resource without read right is hidden", env.keys.user("u2"), map[string]int{readable: 0, gone: 0, job: 0}},
		{"actor of the deletion sees only the deletion of the deleted resource", env.keys.user("u3"), map[string]int{readable: 0, gone: 1, job: 0}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for id, want := range test.want {
				if got := count(test.token, id); got != want {
					t.Errorf("resource %v: got %v entries, want %v", id, got, want)
				}
			}
		})
	}

	t.Run("the total counts only visible entries", func(t *testing.T) {
		list := entriesOf(t, env.keys.user("u3"), gone, nil)
		if list.Total != 1 {
			t.Errorf("%v", list.Total)
		}
	})

	t.Run("a resource that permissions-v2 forgets is judged by actor and owner", func(t *testing.T) {
		env.perms.remove("devices", readable)
		defer env.perms.changed()
		defer env.perms.set("devices", readable, "u1")
		env.perms.changed()
		if got := count(env.keys.user("u2"), readable); got != 0 {
			t.Errorf("u2 got %v", got)
		}
		if got := count(env.keys.user("u1"), readable); got != 1 {
			t.Errorf("u1 got %v", got)
		}
	})

	t.Run("filtering by another user shows only what is visible anyway", func(t *testing.T) {
		if got := len(entriesOf(t, env.keys.user("u1"), gone, url.Values{"actor": {"u3"}}).Entries); got != 1 {
			t.Errorf("owner filters the deleter: %v", got)
		}
		if got := len(entriesOf(t, env.keys.user("u2"), readable, url.Values{"actor": {"u1"}}).Entries); got != 0 {
			t.Errorf("u2 filters u1 on a resource u2 may not read: %v", got)
		}
	})

	t.Run("a global list does not leak other resources", func(t *testing.T) {
		list := model.EntryList{}
		if code, err := env.get(env.keys.user("u2"), "/entries?limit=1000", &list); err != nil || code != 200 {
			t.Fatal(code, err)
		}
		for _, e := range list.Entries {
			if e.Resource.Id == readable || e.Resource.Id == gone || e.Resource.Id == job {
				t.Errorf("u2 sees %#v", e)
			}
		}
	})
}

func TestActorSeesOwnEntriesWithoutReadRightButOwnerDoesNot(t *testing.T) {
	skipShort(t)
	id := newId("device")
	env.perms.set("devices", id) // exists, nobody may read
	putDevice(t, id, "u-actor", "u-owner", time.Now())
	waitForEntries(t, id, 1)
	rights := map[string]any{"user_rights": map[string]any{}}
	if err := env.produce("devices", id+"/rights", map[string]any{"command": "RIGHTS", "id": id, "rights": rights, "previous": rights,
		"audit": audit("u-actor", time.Now(), newId("req"))}); err != nil {
		t.Fatal(err)
	}
	waitForEntries(t, id, 2)
	if got := len(entriesOf(t, env.keys.user("u-actor"), id, nil).Entries); got != 2 {
		t.Errorf("actor sees %v entries, want 2 (also the rights change)", got)
	}
	if got := len(entriesOf(t, env.keys.user("u-owner"), id, nil).Entries); got != 0 {
		t.Errorf("owner without read right sees %v entries", got)
	}
}

func TestPermissionsAreAskedOncePerResourceAndCachedAcrossRequests(t *testing.T) {
	skipShort(t)
	id := newId("location")
	env.perms.set("locations", id, "u-many")
	// more entries than one scan batch (500), so the answer has to survive the batches of one request
	for i := 0; i < 600; i++ {
		if err := env.produce("locations", id, map[string]any{"command": "PUT", "id": id, "location": map[string]any{"id": id, "owner_id": "x"},
			"audit": audit("x", time.Now(), newId("req"))}); err != nil {
			t.Fatal(err)
		}
	}
	waitForEntries(t, id, 1)
	eventually(t, "all entries", func() bool {
		return entriesOf(t, env.keys.admin(), id, url.Values{"limit": {"1"}}).Total >= 600
	})
	env.perms.changed() // nothing of an earlier request is left in the caches
	before := env.perms.callsTo("locations")
	if list := entriesOf(t, env.keys.user("u-many"), id, url.Values{"limit": {"1"}}); list.Total != 600 {
		t.Fatalf("total %v", list.Total)
	}
	if calls := env.perms.callsTo("locations") - before; calls != 1 {
		t.Errorf("600 entries of one resource caused %v calls to permissions-v2, want 1", calls)
	}
	if list := entriesOf(t, env.keys.user("u-many"), id, url.Values{"limit": {"1"}}); list.Total != 600 {
		t.Fatalf("total %v", list.Total)
	}
	if calls := env.perms.callsTo("locations") - before; calls != 1 {
		t.Errorf("a second request within the ttl caused another call: %v calls", calls)
	}
}

func TestActors(t *testing.T) {
	skipShort(t)
	now := time.Now().Add(-time.Hour)
	visible, hidden := newId("device"), newId("device")
	seenActor, hiddenActor := newId("actor-seen"), newId("actor-hidden")
	env.perms.set("devices", visible, "u1")
	env.perms.set("devices", hidden) // nobody may read
	putDevice(t, visible, seenActor, "x", now)
	putDevice(t, hidden, hiddenActor, "x", now)
	waitForEntries(t, visible, 1)
	waitForEntries(t, hidden, 1)

	ids := func(token string) []string {
		var actors []model.ActorInfo
		if code, err := env.get(token, "/actors", &actors); err != nil || code != 200 {
			t.Fatal(code, err)
		}
		result := []string{}
		for _, a := range actors {
			result = append(result, a.Id)
			if a.Id == seenActor && a.Name != "name-of-"+seenActor {
				t.Errorf("name of actor: %#v", a)
			}
		}
		return result
	}
	if got := ids(env.keys.admin()); !slices.Contains(got, seenActor) || !slices.Contains(got, hiddenActor) {
		t.Errorf("admin: %v", got)
	}
	if got := ids(env.keys.user("u1")); !slices.Contains(got, seenActor) || slices.Contains(got, hiddenActor) {
		t.Errorf("user: %v", got)
	}
	if got := ids(env.keys.user("u2")); slices.Contains(got, seenActor) || slices.Contains(got, hiddenActor) {
		t.Errorf("user without rights: %v", got)
	}
}

func TestListFilterAndPaging(t *testing.T) {
	skipShort(t)
	id := newId("location")
	t0 := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	env.perms.set("locations", id, "u1")
	for i := 0; i < 5; i++ {
		actor := "u1"
		if i%2 == 1 {
			actor = "u9"
		}
		previous := map[string]any(nil)
		if i > 0 {
			previous = map[string]any{"id": id}
		}
		if err := env.produce("locations", id, map[string]any{"command": "PUT", "id": id, "location": map[string]any{"id": id}, "previous": previous,
			"audit": audit(actor, t0.Add(time.Duration(i)*time.Minute), "r")}); err != nil {
			t.Fatal(err)
		}
	}
	waitForEntries(t, id, 5)

	for _, who := range []struct{ name, token string }{{"admin", env.keys.admin()}, {"user", env.keys.user("u1")}} {
		t.Run(who.name, func(t *testing.T) {
			page := entriesOf(t, who.token, id, url.Values{"limit": {"2"}})
			if page.Total != 5 || len(page.Entries) != 2 || !page.Entries[0].Time.Equal(t0.Add(4*time.Minute)) || !page.Entries[1].Time.Equal(t0.Add(3*time.Minute)) {
				t.Errorf("first page %v %v", page.Total, page.Entries)
			}
			page = entriesOf(t, who.token, id, url.Values{"limit": {"2"}, "offset": {"4"}})
			if page.Total != 5 || len(page.Entries) != 1 || !page.Entries[0].Time.Equal(t0) {
				t.Errorf("last page %v %v", page.Total, page.Entries)
			}
			if page.Truncated {
				t.Error("not truncated")
			}
			if got := entriesOf(t, who.token, id, url.Values{"action": {"create"}}); got.Total != 1 {
				t.Errorf("action filter %v", got.Total)
			}
			if got := entriesOf(t, who.token, id, url.Values{"action": {"update", "create"}}); got.Total != 5 {
				t.Errorf("repeated action filter %v", got.Total)
			}
			if got := entriesOf(t, who.token, id, url.Values{"resource_type": {"hub", "location"}}); got.Total != 5 {
				t.Errorf("type filter %v", got.Total)
			}
			if got := entriesOf(t, who.token, id, url.Values{"resource_type": {"hub"}}); got.Total != 0 {
				t.Errorf("type filter %v", got.Total)
			}
			if got := entriesOf(t, who.token, id, url.Values{"actor": {"u9"}}); got.Total != 2 {
				t.Errorf("actor filter %v", got.Total)
			}
			from, to := t0.Add(time.Minute).Format(time.RFC3339), t0.Add(3*time.Minute).Format(time.RFC3339)
			if got := entriesOf(t, who.token, id, url.Values{"from": {from}, "to": {to}}); got.Total != 3 {
				t.Errorf("time filter %v", got.Total)
			}
		})
	}
	t.Run("actor me", func(t *testing.T) {
		if got := entriesOf(t, env.keys.user("u1"), id, url.Values{"actor": {"me"}}); got.Total != 3 {
			t.Errorf("%v", got.Total)
		}
		if got := entriesOf(t, env.keys.user("u9"), id, url.Values{"actor": {"me"}}); got.Total != 2 {
			t.Errorf("u9 may not read the location but sees the entries it caused: %v", got.Total)
		}
	})
}

func TestRequestValidation(t *testing.T) {
	skipShort(t)
	if code, _ := env.get("", "/entries", nil); code != http.StatusUnauthorized {
		t.Errorf("without token: %v", code)
	}
	if code, _ := env.get("", "/actors", nil); code != http.StatusUnauthorized {
		t.Errorf("without token: %v", code)
	}
	for _, query := range []string{"from=yesterday", "to=x", "limit=many", "offset=-x"} {
		if code, _ := env.get(env.keys.admin(), "/entries?"+query, nil); code != http.StatusBadRequest {
			t.Errorf("%v: %v", query, code)
		}
	}
	if code, _ := env.get("", "/health", nil); code != http.StatusOK {
		t.Errorf("health: %v", code)
	}
	if code, _ := env.get("", "/doc", nil); code != http.StatusOK {
		t.Errorf("doc: %v", code)
	}
}

func TestPublicTypesAreVisibleToEveryUserWithoutAPermissionsCall(t *testing.T) {
	skipShort(t)
	id := newId("device-type")
	if err := env.produce("device-types", id, map[string]any{"command": "PUT", "id": id,
		"device_type": map[string]any{"id": id, "name": "dt"}, "audit": audit("u1", time.Now(), newId("req"))}); err != nil {
		t.Fatal(err)
	}
	waitForEntries(t, id, 1)

	// a user who is not involved at all sees the entry; permissions-v2 answers 404 for this topic, which must not become a 500
	if got := entriesOf(t, env.keys.user("u2"), id, nil); len(got.Entries) != 1 || got.Total != 1 {
		t.Errorf("%#v", got)
	}
	if code, err := env.get(env.keys.user("u2"), "/actors", nil); err != nil || code != 200 {
		t.Errorf("actors: %v %v", code, err)
	}
	if env.perms.asked("device-types") {
		t.Error("permissions-v2 was asked about device types")
	}
}

func TestRightsEntriesNeedTheAdministrateRight(t *testing.T) {
	skipShort(t)
	id := newId("hub")
	env.perms.set("hubs", id, "reader", "manager", "u-actor")
	env.perms.setAdmin("hubs", id, "manager")
	rights := map[string]any{"user_rights": map[string]any{"x": map[string]any{"read": true, "write": false, "administrate": false, "execute": false}}}
	if err := env.produce("hubs", id+"/rights", map[string]any{"command": "RIGHTS", "id": id, "rights": rights, "previous": rights,
		"audit": audit("u-actor", time.Now(), newId("req"))}); err != nil {
		t.Fatal(err)
	}
	waitForEntries(t, id, 1)
	rightsOf := func(token string) int {
		return len(entriesOf(t, token, id, url.Values{"action": {model.ActionRights}}).Entries)
	}
	for name, test := range map[string]struct {
		token string
		want  int
	}{
		"admin":                  {env.keys.admin(), 1},
		"administrate right":     {env.keys.user("manager"), 1},
		"actor":                  {env.keys.user("u-actor"), 1},
		"read right only":        {env.keys.user("reader"), 0},
		"user without any right": {env.keys.user("stranger"), 0},
	} {
		if got := rightsOf(test.token); got != test.want {
			t.Errorf("%v: got %v, want %v", name, got, test.want)
		}
	}
}

func TestActorsAreCachedPerUser(t *testing.T) {
	skipShort(t)
	id := newId("device")
	first, second := newId("actor-first"), newId("actor-second")
	env.perms.set("devices", id, "u-cache")
	putDevice(t, id, first, "x", time.Now())
	waitForEntries(t, id, 1)
	actorsOf := func() []string {
		var actors []model.ActorInfo
		if code, err := env.get(env.keys.user("u-cache"), "/actors", &actors); err != nil || code != 200 {
			t.Fatal(code, err)
		}
		ids := []string{}
		for _, a := range actors {
			ids = append(ids, a.Id)
		}
		return ids
	}
	if got := actorsOf(); !slices.Contains(got, first) {
		t.Fatalf("%v", got)
	}
	putDevice(t, id, second, "x", time.Now())
	waitForEntries(t, id, 2)
	if got := actorsOf(); slices.Contains(got, second) {
		t.Errorf("the second answer within the cache time should be the first: %v", got)
	}
}
