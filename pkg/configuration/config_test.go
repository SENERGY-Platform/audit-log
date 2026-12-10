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
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadKeepsDefaultsAndFileValues(t *testing.T) {
	c, err := Load(writeConfig(t, `{"kafka_url":"k:9092","permissions_url":"http://p","keycloak_cert_url":"http://kc","retention":"720h","topics":["devices"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.ConsumerGroup != "audit-log" || c.MongoDatabase != "audit_log" || c.MongoCollection != "entries" {
		t.Errorf("defaults lost: %v", c)
	}
	if c.Retention.Duration != 720*time.Hour || len(c.Topics) != 1 {
		t.Errorf("%v", c)
	}
}

func TestRetentionZeroMeansUnlimited(t *testing.T) {
	c, err := Load(writeConfig(t, `{"kafka_url":"k","permissions_url":"p","keycloak_cert_url":"c","retention":"0"}`))
	if err != nil || c.Retention.Duration != 0 {
		t.Errorf("%v %v", err, c.Retention)
	}
}

func TestEnvironmentOverridesFile(t *testing.T) {
	t.Setenv("KAFKA_URL", "env:9092")
	t.Setenv("RETENTION", "24h")
	t.Setenv("TOPICS", "devices, hubs")
	t.Setenv("MAX_SCAN", "7")
	t.Setenv("MONGO_PASSWORD", "secret-value")
	c, err := Load(writeConfig(t, `{"kafka_url":"file:9092","permissions_url":"p","keycloak_cert_url":"c"}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.KafkaUrl != "env:9092" || c.Retention.Duration != 24*time.Hour || len(c.Topics) != 2 || c.Topics[1] != "hubs" || c.MaxScan != 7 {
		t.Errorf("%v", c)
	}
	for _, text := range []string{fmt.Sprint(c), fmt.Sprintf("%#v", c)} {
		if strings.Contains(text, "secret-value") {
			t.Errorf("secret printed: %v", text)
		}
	}
}

func TestInvalidConfigIsRejected(t *testing.T) {
	for name, content := range map[string]string{
		"unknown topic":      `{"kafka_url":"k","permissions_url":"p","keycloak_cert_url":"c","topics":["nope"]}`,
		"missing kafka":      `{"permissions_url":"p","keycloak_cert_url":"c"}`,
		"missing cert url":   `{"kafka_url":"k","permissions_url":"p"}`,
		"negative retention": `{"kafka_url":"k","permissions_url":"p","keycloak_cert_url":"c","retention":"-1h"}`,
		"bad duration":       `{"kafka_url":"k","permissions_url":"p","keycloak_cert_url":"c","retention":"soon"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(writeConfig(t, content)); err == nil {
				t.Error("expected error")
			}
		})
	}
}
