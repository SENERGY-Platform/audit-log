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
	"fmt"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SENERGY-Platform/audit-log/pkg/model"
)

var counter atomic.Int64

func newId(prefix string) string {
	return fmt.Sprintf("%s-%d-%d", prefix, time.Now().UnixNano(), counter.Add(1))
}

func audit(actor string, at time.Time, requestId string) map[string]any {
	return map[string]any{
		"time":       at.UTC().Format(time.RFC3339Nano),
		"actor":      map[string]any{"id": actor, "name": "name-of-" + actor, "type": "user", "client": "test"},
		"request_id": requestId,
	}
}

func skipShort(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
}

// entriesOf reads the entries of a resource as the given token
func entriesOf(t *testing.T, token string, resourceId string, more url.Values) model.EntryList {
	t.Helper()
	query := url.Values{"resource_id": {resourceId}}
	for key, values := range more {
		query[key] = values
	}
	list := model.EntryList{}
	code, err := env.get(token, "/entries?"+query.Encode(), &list)
	if err != nil || code != 200 {
		t.Fatalf("unexpected response %v %v", code, err)
	}
	return list
}

// waitForEntries waits as admin until the resource has n entries
func waitForEntries(t *testing.T, resourceId string, n int) []model.Entry {
	t.Helper()
	var list model.EntryList
	eventually(t, fmt.Sprintf("%d entries of %s", n, resourceId), func() bool {
		list = entriesOf(t, env.keys.admin(), resourceId, nil)
		return len(list.Entries) >= n
	})
	return list.Entries
}
