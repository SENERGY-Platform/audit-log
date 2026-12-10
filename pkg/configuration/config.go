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
package configuration

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	struct_logger "github.com/SENERGY-Platform/go-service-base/struct-logger"

	"github.com/SENERGY-Platform/audit-log/pkg/model"
)

type Config struct {
	Port     string `json:"port"`
	LogLevel string `json:"log_level"`

	KafkaUrl string `json:"kafka_url"`
	// ConsumerGroup is read from "latest" on its first start, afterwards from its committed offsets
	ConsumerGroup string   `json:"consumer_group"`
	Topics        []string `json:"topics"`

	MongoUrl        string `json:"mongo_url"`
	MongoUser       string `json:"mongo_user"`
	MongoPassword   string `json:"mongo_password" config:"secret"`
	MongoAuthSource string `json:"mongo_auth_source"`
	MongoDatabase   string `json:"mongo_database"`
	// MongoCollection holds the entries
	MongoCollection string `json:"mongo_collection"`

	// Retention is how long entries are kept, measured on their time. 0 means unlimited.
	// The service creates, changes or removes the TTL index on time at start accordingly.
	Retention Duration `json:"retention"`

	PermissionsUrl string `json:"permissions_url"`
	// KeycloakCertUrl is the certs endpoint of the realm (.../protocol/openid-connect/certs).
	// The websocket validates the token it receives in its first message with it, nothing in front of the service sees that message.
	KeycloakCertUrl string `json:"keycloak_cert_url"`

	// PermissionCacheTtl is how long the answer of permissions-v2 about a resource is reused for the same user, across requests
	// and websocket connections. Unknown (deleted) resources are not cached.
	PermissionCacheTtl Duration `json:"permission_cache_ttl"`
	// WsAuthTimeout is how long a new websocket connection may stay without a valid auth message
	WsAuthTimeout Duration `json:"ws_auth_timeout"`
	// MaxScan limits how many entries the visibility check of a request reads for non-admins, see controller.List
	MaxScan      int `json:"max_scan"`
	DefaultLimit int `json:"default_limit"`
	MaxLimit     int `json:"max_limit"`

	logger *slog.Logger
}

func Default() Config {
	return Config{
		Port:               "8080",
		LogLevel:           "info",
		ConsumerGroup:      "audit-log",
		Topics:             model.DefaultTopics(),
		MongoUrl:           "mongodb://localhost:27017",
		MongoAuthSource:    "admin",
		MongoDatabase:      "audit_log",
		MongoCollection:    "entries",
		PermissionCacheTtl: Duration{30 * time.Second},
		WsAuthTimeout:      Duration{10 * time.Second},
		MaxScan:            100000,
		DefaultLimit:       50,
		MaxLimit:           1000,
	}
}

// Load reads the json file and overrides fields by environment variables (KafkaUrl --> KAFKA_URL).
func Load(location string) (config Config, err error) {
	config = Default()
	file, err := os.Open(location)
	if err != nil {
		return config, err
	}
	defer file.Close()
	if err = json.NewDecoder(file).Decode(&config); err != nil {
		return config, err
	}
	if err = handleEnvironmentVars(&config, os.Getenv); err != nil {
		return config, err
	}
	return config, config.Validate()
}

func (this Config) Validate() error {
	if this.KafkaUrl == "" {
		return fmt.Errorf("kafka_url is required")
	}
	if this.PermissionsUrl == "" {
		return fmt.Errorf("permissions_url is required")
	}
	if this.KeycloakCertUrl == "" {
		return fmt.Errorf("keycloak_cert_url is required")
	}
	if this.Retention.Duration < 0 {
		return fmt.Errorf("retention must not be negative")
	}
	return model.ValidateTopics(this.Topics)
}

func (this *Config) GetLogger() *slog.Logger {
	if this.logger == nil {
		this.logger = struct_logger.New(struct_logger.Config{
			Handler: struct_logger.JsonHandlerSelector,
			Level:   this.LogLevel,
			TimeUtc: true,
			AddMeta: true,
		}, os.Stdout, "github.com/SENERGY-Platform", "audit-log")
	}
	return this.logger
}

func (this *Config) SetLogger(logger *slog.Logger) {
	this.logger = logger
}

func isSecret(field reflect.StructField) bool {
	return strings.Contains(field.Tag.Get("config"), "secret")
}

type plainConfig Config

func (this Config) masked() plainConfig {
	v := reflect.ValueOf(&this).Elem()
	for i := 0; i < v.NumField(); i++ {
		if isSecret(v.Type().Field(i)) && v.Field(i).Kind() == reflect.String && v.Field(i).String() != "" {
			v.Field(i).SetString("***")
		}
	}
	return plainConfig(this)
}

func (this Config) String() string   { return fmt.Sprintf("%+v", this.masked()) }
func (this Config) GoString() string { return fmt.Sprintf("%#v", this.masked()) }

func (this Config) MarshalJSON() ([]byte, error) {
	type alias plainConfig
	return json.Marshal(alias(this.masked()))
}

var camel = regexp.MustCompile("(^[^A-Z]*|[A-Z]*)([A-Z][^A-Z]+|$)")

func fieldNameToEnvName(s string) string {
	var a []string
	for _, sub := range camel.FindAllStringSubmatch(s, -1) {
		if sub[1] != "" {
			a = append(a, sub[1])
		}
		if sub[2] != "" {
			a = append(a, sub[2])
		}
	}
	return strings.ToUpper(strings.Join(a, "_"))
}

func handleEnvironmentVars(config *Config, getEnv func(key string) string) error {
	configValue := reflect.Indirect(reflect.ValueOf(config))
	configType := configValue.Type()
	for index := 0; index < configType.NumField(); index++ {
		field := configType.Field(index)
		if !field.IsExported() {
			continue
		}
		envName := fieldNameToEnvName(field.Name)
		envValue := getEnv(envName)
		if envValue == "" {
			continue
		}
		logged := envValue
		if isSecret(field) {
			logged = "***"
		}
		fmt.Println("use environment variable: ", envName, " = ", logged)
		target := configValue.Field(index)
		if setter, ok := target.Addr().Interface().(interface{ SetString(string) error }); ok {
			if err := setter.SetString(envValue); err != nil {
				return fmt.Errorf("invalid env variable %v=%v: %w", envName, logged, err)
			}
			continue
		}
		switch target.Kind() {
		case reflect.String:
			target.SetString(envValue)
		case reflect.Int, reflect.Int64:
			i, err := strconv.ParseInt(envValue, 10, 64)
			if err != nil {
				return fmt.Errorf("invalid env variable %v=%v: %w", envName, logged, err)
			}
			target.SetInt(i)
		case reflect.Bool:
			b, err := strconv.ParseBool(envValue)
			if err != nil {
				return fmt.Errorf("invalid env variable %v=%v: %w", envName, logged, err)
			}
			target.SetBool(b)
		case reflect.Slice:
			values := []string{}
			for _, element := range strings.Split(envValue, ",") {
				values = append(values, strings.TrimSpace(element))
			}
			target.Set(reflect.ValueOf(values))
		}
	}
	return nil
}

// Duration reads "720h" style strings from json and environment. "0" and "" mean zero.
type Duration struct {
	time.Duration
}

func (this *Duration) SetString(str string) error {
	if str == "" {
		this.Duration = 0
		return nil
	}
	d, err := time.ParseDuration(str)
	if err != nil {
		return err
	}
	this.Duration = d
	return nil
}

func (this *Duration) UnmarshalJSON(bytes []byte) error {
	var str string
	if err := json.Unmarshal(bytes, &str); err != nil {
		return err
	}
	return this.SetString(str)
}

func (this Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(this.Duration.String())
}
