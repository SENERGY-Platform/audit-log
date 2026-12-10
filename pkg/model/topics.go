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
package model

import "fmt"

type TopicKind int

const (
	// KindResource: device-repository resource topics, which also carry RIGHTS messages of permissions-v2
	KindResource TopicKind = iota
	KindDeviceCommand
	KindMeterExtractorApply
)

type TopicInfo struct {
	Kind TopicKind
	// ResourceType and Field are only set for KindResource.
	// Field is the key of the resource object in the message.
	ResourceType string
	Field        string
	// PermissionsTopic is the topic id in permissions-v2 of the resource type.
	// Empty for the ontology and device types: device-repository does not register them in permissions-v2
	// and lets every authenticated user read them (its read endpoints ignore the token).
	PermissionsTopic string
}

const (
	TopicDeviceCommandExecutions = "device-command-executions"
	TopicMeterExtractorApplies   = "meter-extractor-applies"
)

var Topics = map[string]TopicInfo{
	"devices":         {Kind: KindResource, ResourceType: "device", Field: "device", PermissionsTopic: "devices"},
	"hubs":            {Kind: KindResource, ResourceType: "hub", Field: "hub", PermissionsTopic: "hubs"},
	"things":          {Kind: KindResource, ResourceType: "thing", Field: "thing", PermissionsTopic: "things"},
	"graphs":          {Kind: KindResource, ResourceType: "graph", Field: "graph", PermissionsTopic: "graphs"},
	"device-groups":   {Kind: KindResource, ResourceType: "device-group", Field: "device_group", PermissionsTopic: "device-groups"},
	"locations":       {Kind: KindResource, ResourceType: "location", Field: "location", PermissionsTopic: "locations"},
	"device-types":    {Kind: KindResource, ResourceType: "device-type", Field: "device_type"},
	"protocols":       {Kind: KindResource, ResourceType: "protocol", Field: "protocol"},
	"concepts":        {Kind: KindResource, ResourceType: "concept", Field: "concept"},
	"characteristics": {Kind: KindResource, ResourceType: "characteristic", Field: "characteristic"},
	"aspects":         {Kind: KindResource, ResourceType: "aspect", Field: "aspect"},
	"aspect-classes":  {Kind: KindResource, ResourceType: "aspect-class", Field: "aspect_class"},
	"functions":       {Kind: KindResource, ResourceType: "function", Field: "function"},
	"device-classes":  {Kind: KindResource, ResourceType: "device-class", Field: "device_class"},

	TopicDeviceCommandExecutions: {Kind: KindDeviceCommand},
	TopicMeterExtractorApplies:   {Kind: KindMeterExtractorApply},
}

// DefaultTopics is the default of the configuration: every known topic.
func DefaultTopics() []string {
	return []string{
		"devices", "hubs", "things", "graphs", "device-groups", "locations",
		"device-types", "protocols", "concepts", "characteristics", "aspects", "aspect-classes", "functions", "device-classes",
		TopicDeviceCommandExecutions, TopicMeterExtractorApplies,
	}
}

// PermissionsTopic returns the topic id of permissions-v2 for a resource type.
// ok is false for types permissions-v2 does not manage: meter-extractor-job and the public types, see IsPublic.
func PermissionsTopic(resourceType string) (topic string, ok bool) {
	for _, info := range Topics {
		if info.Kind == KindResource && info.ResourceType == resourceType {
			return info.PermissionsTopic, info.PermissionsTopic != ""
		}
	}
	return "", false
}

// IsPublic tells whether every authenticated user may read resources of the type (device types, protocols and the ontology).
func IsPublic(resourceType string) bool {
	for _, info := range Topics {
		if info.Kind == KindResource && info.ResourceType == resourceType {
			return info.PermissionsTopic == ""
		}
	}
	return false
}

func ValidateTopics(topics []string) error {
	for _, topic := range topics {
		if _, ok := Topics[topic]; !ok {
			return fmt.Errorf("unknown topic %q: no mapping to an audit entry", topic)
		}
	}
	return nil
}
