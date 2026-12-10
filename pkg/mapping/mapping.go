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
// Package mapping turns a Kafka message into an audit entry.
package mapping

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/SENERGY-Platform/audit-log/pkg/model"
	models "github.com/SENERGY-Platform/models/go/models"
)

// ErrUnmappable marks a message that can never become an entry (malformed, wrong command for the topic, no resource id).
// Retrying does not help, the consumer skips it.
var ErrUnmappable = errors.New("unmappable message")

type Message struct {
	Topic     string
	Partition int
	Offset    int64
	Key       []byte
	Value     []byte
	Time      time.Time // kafka timestamp
}

// Map builds the entry of a message. The entry has no database id yet.
//
// A message without an audit block is not dropped: the actor is "unknown" and the time the kafka timestamp.
func Map(msg Message, receivedAt time.Time) (entry model.Entry, err error) {
	info, ok := model.Topics[msg.Topic]
	if !ok {
		return entry, fmt.Errorf("%w: unknown topic %q", ErrUnmappable, msg.Topic)
	}
	envelope := map[string]json.RawMessage{}
	if err = json.Unmarshal(msg.Value, &envelope); err != nil {
		return entry, fmt.Errorf("%w: %v", ErrUnmappable, err)
	}
	command := stringOf(envelope["command"])
	id := stringOf(envelope["id"])

	previous, err := objectOf(envelope["previous"])
	if err != nil {
		return entry, fmt.Errorf("%w: previous: %v", ErrUnmappable, err)
	}

	entry = model.Entry{
		Source:     model.Source{Topic: msg.Topic, Partition: msg.Partition, Offset: msg.Offset},
		ReceivedAt: receivedAt.UTC(),
		Previous:   previous,
	}
	applyAudit(&entry, envelope["audit"], msg.Time)

	switch info.Kind {
	case model.KindResource:
		err = mapResource(&entry, info, command, id, msg.Key, envelope)
	case model.KindDeviceCommand:
		err = mapDeviceCommand(&entry, command, envelope)
	case model.KindMeterExtractorApply:
		err = mapApply(&entry, command, envelope)
	}
	if err != nil {
		return model.Entry{}, fmt.Errorf("%w: %v", ErrUnmappable, err)
	}
	if entry.Resource.Id == "" {
		return model.Entry{}, fmt.Errorf("%w: missing resource id", ErrUnmappable)
	}
	return entry, nil
}

func applyAudit(entry *model.Entry, raw json.RawMessage, kafkaTime time.Time) {
	entry.Time = kafkaTime.UTC()
	entry.Actor = model.Actor{Type: string(models.AuditActorUnknown)}
	entry.Cause = model.CauseDirect
	if isNull(raw) {
		return
	}
	audit := models.AuditInfo{}
	if err := json.Unmarshal(raw, &audit); err != nil {
		// an audit entry with an unknown actor is worth more than none
		return
	}
	if !audit.Time.IsZero() {
		entry.Time = audit.Time.UTC()
	}
	entry.Actor = model.Actor{Id: audit.Actor.Id, Name: audit.Actor.Name, Type: string(audit.Actor.Type), Client: audit.Actor.Client}
	if entry.Actor.Type == "" {
		entry.Actor.Type = string(models.AuditActorUnknown)
	}
	entry.RequestId = audit.RequestId
	switch audit.Cause {
	case models.AuditCauseCascade:
		entry.Cause = model.CauseCascade
	case models.AuditCauseResync:
		entry.Cause = model.CauseResync
	}
}

func mapResource(entry *model.Entry, info model.TopicInfo, command string, id string, key []byte, envelope map[string]json.RawMessage) (err error) {
	entry.Resource = model.Resource{Type: info.ResourceType, Id: id}
	switch command {
	case "PUT":
		entry.Current, err = objectOf(envelope[info.Field])
		if err != nil {
			return fmt.Errorf("%s: %w", info.Field, err)
		}
		entry.Action = model.ActionCreate
		if entry.Previous != nil {
			entry.Action = model.ActionUpdate
		}
		if entry.Cause == model.CauseResync {
			// previous is null because the state before is unknown, not because the resource is new
			entry.Action = model.ActionResync
		}
	case "DELETE":
		entry.Action = model.ActionDelete
		if entry.Previous == nil {
			// producers without the audit extension only send the deleted object
			entry.Previous, err = objectOf(envelope[info.Field])
			if err != nil {
				return fmt.Errorf("%s: %w", info.Field, err)
			}
		}
	case "RIGHTS":
		entry.Action = model.ActionRights
		entry.Current, err = objectOf(envelope["rights"])
		if err != nil {
			return fmt.Errorf("rights: %w", err)
		}
		if id == "" {
			// permissions-v2 uses the key "<id>/rights"
			entry.Resource.Id = strings.TrimSuffix(string(key), "/rights")
		}
	default:
		return fmt.Errorf("unexpected command %q on topic %q", command, entry.Source.Topic)
	}
	if entry.Resource.Id == "" && entry.Current != nil {
		entry.Resource.Id, _ = entry.Current["id"].(string)
	}
	entry.OwnerId = ownerOf(entry.Current)
	if entry.OwnerId == "" {
		entry.OwnerId = ownerOf(entry.Previous)
	}
	return nil
}

func mapDeviceCommand(entry *model.Entry, command string, envelope map[string]json.RawMessage) error {
	if command != "EXECUTE" {
		return fmt.Errorf("unexpected command %q on topic %q", command, entry.Source.Topic)
	}
	execution, err := objectOf(envelope["execution"])
	if err != nil {
		return fmt.Errorf("execution: %w", err)
	}
	deviceId, _ := execution["device_id"].(string)
	entry.Resource = model.Resource{Type: model.ResourceTypeDevice, Id: deviceId}
	entry.Action = model.ActionCommand
	entry.Details = execution
	if result, ok := execution["result"].(map[string]any); ok {
		entry.Result = &model.Result{Code: intOf(result["code"])}
		entry.Result.Message, _ = result["message"].(string)
	}
	return nil
}

func mapApply(entry *model.Entry, command string, envelope map[string]json.RawMessage) error {
	if command != "APPLY" {
		return fmt.Errorf("unexpected command %q on topic %q", command, entry.Source.Topic)
	}
	apply, err := objectOf(envelope["apply"])
	if err != nil {
		return fmt.Errorf("apply: %w", err)
	}
	jobId, _ := apply["job_id"].(string)
	entry.Resource = model.Resource{Type: model.ResourceTypeMeterExtractorJob, Id: jobId}
	entry.Action = model.ActionApply
	entry.Details = apply
	// jobs have no owner field, the user who applied them is the owner
	entry.OwnerId = entry.Actor.Id
	return nil
}

func ownerOf(obj model.Object) string {
	owner, _ := obj["owner_id"].(string)
	return owner
}

func isNull(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

func stringOf(raw json.RawMessage) string {
	var s string
	if isNull(raw) || json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

// objectOf decodes a JSON object into a schemaless map. Absent and null give nil.
// Numbers become int64 where they are integers and float64 otherwise, so they are stored as numbers.
func objectOf(raw json.RawMessage) (model.Object, error) {
	if isNull(raw) {
		return nil, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	obj := map[string]any{}
	if err := decoder.Decode(&obj); err != nil {
		return nil, fmt.Errorf("not a json object: %v", err)
	}
	for key, value := range obj {
		obj[key] = convertNumbers(value)
	}
	return obj, nil
}

func convertNumbers(value any) any {
	switch v := value.(type) {
	case json.Number:
		if i, err := strconv.ParseInt(string(v), 10, 64); err == nil {
			return i
		}
		f, err := v.Float64()
		if err != nil {
			return string(v)
		}
		return f
	case map[string]any:
		for key, element := range v {
			v[key] = convertNumbers(element)
		}
		return v
	case []any:
		for i, element := range v {
			v[i] = convertNumbers(element)
		}
		return v
	default:
		return value
	}
}

func intOf(value any) int {
	switch v := value.(type) {
	case int64:
		return int(v)
	case float64:
		return int(v)
	default:
		return 0
	}
}
