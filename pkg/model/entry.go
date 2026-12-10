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

// Package model holds the audit entry as it is stored and served.
package model

import (
	"time"

	"go.mongodb.org/mongo-driver/bson/primitive"
)

const (
	ActionCreate  = "create"
	ActionUpdate  = "update"
	ActionDelete  = "delete"
	ActionRights  = "rights"
	ActionCommand = "command"
	ActionApply   = "apply"
	// ActionResync is a stored state that was published again without a recorded change; the state before is unknown,
	// so it cannot be told apart as create or update
	ActionResync = "resync"
)

const (
	CauseDirect  = "direct"
	CauseCascade = "cascade"
	CauseResync  = "resync"
)

const (
	// ResourceTypeMeterExtractorJob is not known to permissions-v2.
	ResourceTypeMeterExtractorJob = "meter-extractor-job"
	ResourceTypeDevice            = "device"
)

type Source struct {
	Topic     string `json:"topic" bson:"topic"`
	Partition int    `json:"partition" bson:"partition"`
	Offset    int64  `json:"offset" bson:"offset"`
}

type Actor struct {
	Id     string `json:"id" bson:"id"`
	Name   string `json:"name,omitempty" bson:"name,omitempty"`
	Type   string `json:"type" bson:"type"` // user|service|system|unknown
	Client string `json:"client,omitempty" bson:"client,omitempty"`
}

type Resource struct {
	Type string `json:"type" bson:"type"`
	Id   string `json:"id" bson:"id"`
}

type Result struct {
	Code    int    `json:"code" bson:"code"`
	Message string `json:"message" bson:"message"`
}

// Object is a JSON object stored without a schema, so the audit log does not have to import every resource model.
type Object = map[string]any

type Entry struct {
	Id         primitive.ObjectID `json:"id" bson:"_id,omitempty"`
	Source     Source             `json:"source" bson:"source"`
	Time       time.Time          `json:"time" bson:"time"`
	ReceivedAt time.Time          `json:"received_at" bson:"received_at"`
	Actor      Actor              `json:"actor" bson:"actor"`
	Action     string             `json:"action" bson:"action"`
	Resource   Resource           `json:"resource" bson:"resource"`
	OwnerId    string             `json:"owner_id,omitempty" bson:"owner_id,omitempty"`
	RequestId  string             `json:"request_id,omitempty" bson:"request_id,omitempty"`
	Cause      string             `json:"cause" bson:"cause"`
	Previous   Object             `json:"previous" bson:"previous"`
	Current    Object             `json:"current" bson:"current"`
	Result     *Result            `json:"result,omitempty" bson:"result,omitempty"`
	Details    Object             `json:"details,omitempty" bson:"details,omitempty"`
}

// Query is the filter of GET /entries and of a websocket subscription.
// Empty fields do not filter.
type Query struct {
	ResourceTypes []string  `json:"resource_type"`
	ResourceId    string    `json:"resource_id"`
	Actors        []string  `json:"actor"` // may contain "me" in requests; resolved by the controller
	Actions       []string  `json:"action"`
	From          time.Time `json:"from"`
	To            time.Time `json:"to"`
}

type EntryList struct {
	Entries []Entry `json:"entries"`
	Total   int64   `json:"total"`
	// Truncated is set when the visibility scan hit its limit; Total is then a lower bound.
	Truncated bool `json:"truncated,omitempty"`
}

type ActorInfo struct {
	Id   string `json:"id"`
	Name string `json:"name,omitempty"`
}
