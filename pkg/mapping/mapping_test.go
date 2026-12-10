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
package mapping

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/SENERGY-Platform/audit-log/pkg/model"
)

var kafkaTime = time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
var auditTime = time.Date(2026, 12, 10, 7, 59, 0, 0, time.UTC)

const auditJson = `"audit":{"time":"2026-12-10T07:59:00Z","actor":{"id":"u1","name":"alice","type":"user","client":"frontend"},"request_id":"r1"}`

func mapMsg(t *testing.T, topic string, key string, value string) (model.Entry, error) {
	t.Helper()
	return Map(Message{Topic: topic, Partition: 2, Offset: 17, Key: []byte(key), Value: []byte(value), Time: kafkaTime}, kafkaTime.Add(time.Second))
}

func TestMapResourceMessages(t *testing.T) {
	t.Run("put without previous is a create with the owner of the object", func(t *testing.T) {
		e, err := mapMsg(t, "devices", "d1", `{"command":"PUT","id":"d1","device":{"id":"d1","name":"n","owner_id":"o1","attributes":[{"key":"a","value":"1"}],"n":2,"f":1.5},`+auditJson+`}`)
		if err != nil {
			t.Fatal(err)
		}
		if e.Action != model.ActionCreate || e.Resource != (model.Resource{Type: "device", Id: "d1"}) {
			t.Errorf("%#v", e)
		}
		if e.Previous != nil || e.Current["name"] != "n" || e.OwnerId != "o1" {
			t.Errorf("%#v", e)
		}
		if e.Current["n"] != int64(2) || e.Current["f"] != 1.5 {
			t.Errorf("numbers are not kept as numbers: %#v", e.Current)
		}
		if e.Source != (model.Source{Topic: "devices", Partition: 2, Offset: 17}) {
			t.Errorf("%#v", e.Source)
		}
		if !e.Time.Equal(auditTime) || e.Actor != (model.Actor{Id: "u1", Name: "alice", Type: "user", Client: "frontend"}) || e.RequestId != "r1" || e.Cause != model.CauseDirect {
			t.Errorf("%#v", e)
		}
	})
	t.Run("put with null previous is a create", func(t *testing.T) {
		e, err := mapMsg(t, "hubs", "h1", `{"command":"PUT","id":"h1","hub":{"id":"h1"},"previous":null,`+auditJson+`}`)
		if err != nil || e.Action != model.ActionCreate || e.Resource.Type != "hub" {
			t.Errorf("%v %#v", err, e)
		}
	})
	t.Run("put with previous is an update, owner falls back to previous", func(t *testing.T) {
		e, err := mapMsg(t, "device-groups", "g1", `{"command":"PUT","id":"g1","device_group":{"id":"g1","name":"new"},"previous":{"id":"g1","name":"old","owner_id":"o2"},`+auditJson+`}`)
		if err != nil {
			t.Fatal(err)
		}
		if e.Action != model.ActionUpdate || e.Previous["name"] != "old" || e.Current["name"] != "new" || e.OwnerId != "o2" || e.Resource.Type != "device-group" {
			t.Errorf("%#v", e)
		}
	})
	t.Run("delete has previous and no current", func(t *testing.T) {
		e, err := mapMsg(t, "things", "t1", `{"command":"DELETE","id":"t1","previous":{"id":"t1","owner_id":"o3"},`+auditJson+`}`)
		if err != nil {
			t.Fatal(err)
		}
		if e.Action != model.ActionDelete || e.Current != nil || e.Previous["id"] != "t1" || e.OwnerId != "o3" {
			t.Errorf("%#v", e)
		}
	})
	t.Run("delete of a producer without audit extension keeps the deleted object as previous", func(t *testing.T) {
		e, err := mapMsg(t, "devices", "d1", `{"command":"DELETE","id":"d1","device":{"id":"d1","name":"gone"}}`)
		if err != nil {
			t.Fatal(err)
		}
		if e.Previous["name"] != "gone" || e.Current != nil {
			t.Errorf("%#v", e)
		}
	})
	t.Run("rights", func(t *testing.T) {
		e, err := mapMsg(t, "devices", "d1/rights", `{"command":"RIGHTS","id":"d1","rights":{"user_rights":{"u1":{"read":true}}},"previous":{"user_rights":{}},`+auditJson+`}`)
		if err != nil {
			t.Fatal(err)
		}
		if e.Action != model.ActionRights || e.Resource != (model.Resource{Type: "device", Id: "d1"}) || e.Current["user_rights"] == nil || e.Previous["user_rights"] == nil {
			t.Errorf("%#v", e)
		}
	})
	t.Run("rights id falls back to the key", func(t *testing.T) {
		e, err := mapMsg(t, "locations", "l9/rights", `{"command":"RIGHTS","rights":{}}`)
		if err != nil || e.Resource.Id != "l9" {
			t.Errorf("%v %#v", err, e)
		}
	})
	t.Run("cascade", func(t *testing.T) {
		e, err := mapMsg(t, "devices", "d1", `{"command":"PUT","id":"d1","device":{"id":"d1"},"audit":{"time":"2026-12-10T07:59:00Z","actor":{"id":"u1","type":"user"},"cause":"cascade"}}`)
		if err != nil || e.Cause != model.CauseCascade {
			t.Errorf("%v %#v", err, e)
		}
	})
	t.Run("resync is neither create nor update", func(t *testing.T) {
		for name, previous := range map[string]string{"without previous": "", "with previous": `"previous":{"id":"d1"},`} {
			e, err := mapMsg(t, "devices", "d1", `{"command":"PUT","id":"d1","device":{"id":"d1"},`+previous+`"audit":{"time":"2026-12-10T07:59:00Z","actor":{"id":"u1","type":"user"},"cause":"resync"}}`)
			if err != nil || e.Cause != model.CauseResync || e.Action != model.ActionResync || e.Current == nil {
				t.Errorf("%v: %v %#v", name, err, e)
			}
		}
	})
	t.Run("message without audit is kept with unknown actor and kafka time", func(t *testing.T) {
		e, err := mapMsg(t, "aspects", "a1", `{"command":"PUT","id":"a1","aspect":{"id":"a1"}}`)
		if err != nil {
			t.Fatal(err)
		}
		if e.Actor != (model.Actor{Type: "unknown"}) || !e.Time.Equal(kafkaTime) || e.Cause != model.CauseDirect || e.Resource.Type != "aspect" {
			t.Errorf("%#v", e)
		}
	})
	t.Run("every resource topic maps to its type", func(t *testing.T) {
		for topic, info := range model.Topics {
			if info.Kind != model.KindResource {
				continue
			}
			e, err := mapMsg(t, topic, "x", `{"command":"PUT","id":"x","`+info.Field+`":{"id":"x"}}`)
			if err != nil || e.Resource.Type != info.ResourceType || e.Current["id"] != "x" {
				t.Errorf("%v: %v %#v", topic, err, e)
			}
		}
	})
}

func TestMapDeviceCommand(t *testing.T) {
	e, err := mapMsg(t, "device-command-executions", "d1", `{"command":"EXECUTE","id":"task1","execution":{"device_id":"d1","service_id":"s1","function_id":"f1","aspect_ids":["a"],"characteristic_id":"c","input":1234.5,"result":{"code":200,"value":[1],"message":"ok"}},"previous":{"service_id":"s2","time":"2026-12-10T07:00:00Z","value":{"energy":1230.1}},`+auditJson+`}`)
	if err != nil {
		t.Fatal(err)
	}
	if e.Action != model.ActionCommand || e.Resource != (model.Resource{Type: "device", Id: "d1"}) {
		t.Errorf("%#v", e)
	}
	if e.Result == nil || e.Result.Code != 200 || e.Result.Message != "ok" {
		t.Errorf("%#v", e.Result)
	}
	if e.Details["function_id"] != "f1" || e.Details["input"] != 1234.5 || e.Current != nil {
		t.Errorf("%#v", e.Details)
	}
	if e.Previous["service_id"] != "s2" {
		t.Errorf("%#v", e.Previous)
	}
}

func TestMapDeviceCommandWithoutPrevious(t *testing.T) {
	e, err := mapMsg(t, "device-command-executions", "d1", `{"command":"EXECUTE","id":"t","execution":{"device_id":"d1","result":{"code":500,"message":"timeout"}},"previous":null,`+auditJson+`}`)
	if err != nil || e.Previous != nil || e.Result.Code != 500 || e.Result.Message != "timeout" {
		t.Errorf("%v %#v", err, e)
	}
}

func TestMapApply(t *testing.T) {
	e, err := mapMsg(t, "meter-extractor-applies", "job1", `{"command":"APPLY","id":"run1","apply":{"job_id":"job1","document":"a.pdf","values":[{"device_id":"d1","value":1234.5}]},"previous":{"values":[{"device_id":"d1","value":1230.1}]},`+auditJson+`}`)
	if err != nil {
		t.Fatal(err)
	}
	if e.Action != model.ActionApply || e.Resource != (model.Resource{Type: "meter-extractor-job", Id: "job1"}) {
		t.Errorf("%#v", e)
	}
	if e.OwnerId != "u1" {
		t.Errorf("owner of a job is the actor, got %q", e.OwnerId)
	}
	if e.Details["document"] != "a.pdf" || e.Previous["values"] == nil {
		t.Errorf("%#v", e)
	}
	if reflect.TypeOf(e.Details["values"]).Kind() != reflect.Slice {
		t.Errorf("%#v", e.Details)
	}
}

func TestMapRejectsUnmappableMessages(t *testing.T) {
	for name, c := range map[string]struct{ topic, value string }{
		"no json":                     {"devices", "no json"},
		"unknown command":             {"devices", `{"command":"EXECUTE","id":"d1"}`},
		"missing id":                  {"devices", `{"command":"PUT","device":{"name":"x"}}`},
		"previous is not an object":   {"devices", `{"command":"PUT","id":"d1","previous":"x"}`},
		"execute on a resource topic": {"hubs", `{"command":"EXECUTE","id":"h1"}`},
		"put on the command topic":    {"device-command-executions", `{"command":"PUT","id":"x"}`},
		"execution without device":    {"device-command-executions", `{"command":"EXECUTE","id":"x","execution":{}}`},
		"apply without job":           {"meter-extractor-applies", `{"command":"APPLY","id":"x","apply":{}}`},
		"unknown topic":               {"nope", `{"command":"PUT","id":"x"}`},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := mapMsg(t, c.topic, "k", c.value)
			if !errors.Is(err, ErrUnmappable) {
				t.Errorf("expected ErrUnmappable, got %v", err)
			}
		})
	}
}
