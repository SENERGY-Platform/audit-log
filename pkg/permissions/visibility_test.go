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
package permissions

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	permissions "github.com/SENERGY-Platform/permissions-v2/pkg/client"

	"github.com/SENERGY-Platform/audit-log/pkg/model"
)

type mockClient struct {
	mux   sync.Mutex
	known map[string]map[string]map[string]bool // topic -> resource -> user -> may read
	calls [][]string
	err   error
}

func (this *mockClient) CheckMultiplePermissionsContext(ctx context.Context, token string, topicId string, ids []string, perms ...permissions.Permission) (map[string]bool, error, int) {
	this.mux.Lock()
	defer this.mux.Unlock()
	this.calls = append(this.calls, append([]string{topicId}, ids...))
	if this.err != nil {
		return nil, this.err, 500
	}
	result := map[string]bool{}
	for _, id := range ids {
		if users, ok := this.known[topicId][id]; ok {
			result[id] = users[token]
		}
	}
	return result, nil, 200
}

func entry(resourceType string, resourceId string, actor string, owner string) model.Entry {
	return model.Entry{Resource: model.Resource{Type: resourceType, Id: resourceId}, Actor: model.Actor{Id: actor}, OwnerId: owner}
}

func TestVisible(t *testing.T) {
	client := &mockClient{known: map[string]map[string]map[string]bool{
		"devices": {"readable": {"alice": true, "bob": false}, "hidden": {"alice": false, "bob": false}},
	}}
	checker := New(client)
	alice := Subject{UserId: "u-alice", Token: "alice"}
	bob := Subject{UserId: "u-bob", Token: "bob"}
	admin := Subject{UserId: "u-admin", Token: "admin", Admin: true}

	entries := []model.Entry{
		entry("device", "readable", "x", "x"),                     // 0 known, alice may read
		entry("device", "hidden", "u-alice", "x"),                 // 1 known, nobody may read, alice was the actor and sees her own entry
		entry("device", "deleted", "u-alice", "x"),                // 2 unknown, alice is the actor
		entry("device", "deleted", "x", "u-alice"),                // 3 unknown, alice is the owner
		entry("device", "deleted", "x", "x"),                      // 4 unknown, alice is neither
		entry("meter-extractor-job", "job", "u-alice", "u-alice"), // 5 not managed by permissions-v2
		entry("meter-extractor-job", "job", "x", "x"),             // 6
	}

	tests := map[string]struct {
		subject Subject
		want    []bool
	}{
		"user alice": {alice, []bool{true, true, true, true, false, true, false}},
		"user bob":   {bob, []bool{false, false, false, false, false, false, false}},
		"admin":      {admin, []bool{true, true, true, true, true, true, true}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := checker.Visible(context.Background(), test.subject, entries, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, test.want) {
				t.Errorf("got %v, want %v", got, test.want)
			}
		})
	}

	t.Run("admin does not ask permissions-v2", func(t *testing.T) {
		client.calls = nil
		_, _ = checker.Visible(context.Background(), admin, entries, nil)
		if len(client.calls) != 0 {
			t.Errorf("%v", client.calls)
		}
	})

	t.Run("one request per topic with distinct ids, the own entries of the caller are not asked", func(t *testing.T) {
		client.calls = nil
		_, _ = checker.Visible(context.Background(), alice, entries, nil)
		if len(client.calls) != 1 || len(client.calls[0]) != 3 {
			t.Errorf("%v", client.calls)
		}
	})

	t.Run("empty user id is not the actor of anonymous entries", func(t *testing.T) {
		got, err := checker.Visible(context.Background(), Subject{Token: "nobody"}, []model.Entry{entry("device", "deleted", "", "")}, nil)
		if err != nil || got[0] {
			t.Errorf("%v %v", got, err)
		}
	})

	t.Run("a failing permissions-v2 is an error and not a decision", func(t *testing.T) {
		failing := New(&mockClient{err: errors.New("down")})
		if _, err := failing.Visible(context.Background(), alice, entries, nil); err == nil {
			t.Error("expected error")
		}
	})
}

func TestCacheKeepsKnownAnswersForTheTtlOnly(t *testing.T) {
	client := &mockClient{known: map[string]map[string]map[string]bool{"devices": {"d1": {"alice": true}}}}
	checker := New(client)
	alice := Subject{UserId: "u-alice", Token: "alice"}
	cache := NewCache(time.Minute)
	now := time.Now()
	cache.now = func() time.Time { return now }
	e := []model.Entry{entry("device", "d1", "x", "x"), entry("device", "gone", "x", "x")}

	for i := 0; i < 3; i++ {
		got, err := checker.Visible(context.Background(), alice, e, cache)
		if err != nil || !got[0] || got[1] {
			t.Fatalf("%v %v", got, err)
		}
	}
	// d1 is asked once, "gone" is unknown and not cached, so it is asked every time
	asksForD1 := 0
	for _, call := range client.calls {
		if slices.Contains(call[1:], "d1") {
			asksForD1++
		}
	}
	if asksForD1 != 1 || len(client.calls) != 3 {
		t.Errorf("%v", client.calls)
	}

	now = now.Add(2 * time.Minute)
	_, _ = checker.Visible(context.Background(), alice, e, cache)
	asksForD1 = 0
	for _, call := range client.calls {
		if slices.Contains(call[1:], "d1") {
			asksForD1++
		}
	}
	if asksForD1 != 2 {
		t.Errorf("answer should have expired: %v", client.calls)
	}
}

// rightsClient grants the rights per user and records which right was asked
type rightsClient struct {
	granted map[string]string // token -> rights
	asked   []permissions.Permission
}

func (this *rightsClient) CheckMultiplePermissionsContext(ctx context.Context, token string, topicId string, ids []string, perms ...permissions.Permission) (map[string]bool, error, int) {
	this.asked = append(this.asked, perms...)
	result := map[string]bool{}
	for _, id := range ids {
		result[id] = strings.Contains(this.granted[token], string(perms[0]))
	}
	return result, nil, 200
}

func TestVisibleRightsEntriesAndPublicTypes(t *testing.T) {
	client := &rightsClient{granted: map[string]string{"manager": "ra", "reader": "r"}}
	checker := New(client)
	rights := entry("hub", "h", "u-actor", "x")
	rights.Action = model.ActionRights
	public := entry("device-type", "dt", "x", "x")
	publicRights := entry("device-type", "dt", "x", "x")
	publicRights.Action = model.ActionRights
	entries := []model.Entry{rights, public, publicRights}
	tests := map[string]struct {
		subject Subject
		want    []bool
	}{
		"administrate right": {Subject{UserId: "u-manager", Token: "manager"}, []bool{true, true, false}},
		"read right":         {Subject{UserId: "u-reader", Token: "reader"}, []bool{false, true, false}},
		"actor":              {Subject{UserId: "u-actor", Token: "none"}, []bool{true, true, false}},
		"stranger":           {Subject{UserId: "u-x", Token: "none"}, []bool{false, true, false}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := checker.Visible(context.Background(), test.subject, entries, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, test.want) {
				t.Errorf("got %v, want %v", got, test.want)
			}
		})
	}
	t.Run("rights entries ask for administrate, never read", func(t *testing.T) {
		client.asked = nil
		_, _ = checker.Visible(context.Background(), Subject{UserId: "u-x", Token: "none"}, []model.Entry{rights}, nil)
		if !slices.Equal(client.asked, []permissions.Permission{permissions.Administrate}) {
			t.Errorf("%v", client.asked)
		}
	})
	t.Run("a public type needs no call", func(t *testing.T) {
		client.asked = nil
		_, _ = checker.Visible(context.Background(), Subject{UserId: "u-x", Token: "none"}, []model.Entry{public, publicRights}, nil)
		if len(client.asked) != 0 {
			t.Errorf("%v", client.asked)
		}
	})
}

type hangingClient struct{}

func (hangingClient) CheckMultiplePermissionsContext(ctx context.Context, token string, topicId string, ids []string, perms ...permissions.Permission) (map[string]bool, error, int) {
	<-ctx.Done()
	return nil, ctx.Err(), 0
}

func TestCheckEndsAfterTheTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the timeout")
	}
	start := time.Now()
	_, err := New(hangingClient{}).Visible(context.Background(), Subject{UserId: "u", Token: "t"}, []model.Entry{entry("device", "d", "x", "x")}, nil)
	if err == nil || time.Since(start) > CheckTimeout+5*time.Second {
		t.Errorf("err %v after %v", err, time.Since(start))
	}
}

func TestRequestCacheAsksOncePerResourceAndKeepsOnlyKnownAnswersForLonger(t *testing.T) {
	client := &mockClient{known: map[string]map[string]map[string]bool{"devices": {"d1": {"alice": true}}}}
	checker := New(client)
	alice := Subject{UserId: "u-alice", Token: "alice"}
	many := []model.Entry{}
	for i := 0; i < 300; i++ {
		many = append(many, entry("device", "d1", "x", "x"), entry("device", "gone", "x", "x"))
	}
	request := checker.RequestCache(alice)
	// two scan batches of the same request
	for i := 0; i < 2; i++ {
		if _, err := checker.Visible(context.Background(), alice, many, request); err != nil {
			t.Fatal(err)
		}
	}
	if len(client.calls) != 1 || len(client.calls[0]) != 3 {
		t.Errorf("one call for d1 and gone expected: %v", client.calls)
	}
	// the next request knows d1 from the user cache, but asks for the unknown resource again
	client.calls = nil
	if _, err := checker.Visible(context.Background(), alice, many, checker.RequestCache(alice)); err != nil {
		t.Fatal(err)
	}
	if len(client.calls) != 1 || !slices.Equal(client.calls[0], []string{"devices", "gone"}) {
		t.Errorf("only the unknown resource is asked again: %v", client.calls)
	}
	// another user does not share the answers
	client.calls = nil
	bob := Subject{UserId: "u-bob", Token: "bob"}
	if _, err := checker.Visible(context.Background(), bob, many, checker.RequestCache(bob)); err != nil || len(client.calls) != 1 || len(client.calls[0]) != 3 {
		t.Errorf("%v %v", err, client.calls)
	}
}

func TestUserCacheIsBounded(t *testing.T) {
	c := NewCache(time.Hour)
	c.max = 10
	for i := 0; i < 100; i++ {
		c.set(key{"devices", string(rune('a' + i)), permissions.Read}, stateAllowed)
	}
	if c.size() > 10 {
		t.Errorf("size %v", c.size())
	}
}
