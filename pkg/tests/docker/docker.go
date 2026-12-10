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
// Package docker starts the containers of the integration tests.
//
// Containers are reached by their ip and publish no port, because published ports are not reachable under rootless docker
// in WSL (see the vault note "Integration tests do not reach their containers under rootless Docker").
// Run the tests in the network namespace of the rootless daemon there:
//
//	nsenter -U --preserve-credentials -t $(cat $XDG_RUNTIME_DIR/dockerd-rootless/child_pid) -n /path/to/go test ./...
package docker

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/segmentio/kafka-go"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// startContainer starts again if docker picked an already used port for an exposed port of the image
func startContainer(ctx context.Context, req testcontainers.GenericContainerRequest) (c testcontainers.Container, err error) {
	for attempt := 1; ; attempt++ {
		c, err = testcontainers.GenericContainer(ctx, req)
		if err == nil || attempt >= 5 || !strings.Contains(err.Error(), "address already in use") {
			return c, err
		}
		if c != nil {
			_ = c.Terminate(context.Background())
		}
		select {
		case <-ctx.Done():
			return c, err
		case <-time.After(200 * time.Millisecond):
		}
	}
}

const kafkaStarterScript = "/tmp/start_kafka.sh"

// the advertised address is the container ip, which is only known after the container exists
const kafkaStarterScriptContent = `#!/bin/bash
export KAFKA_ADVERTISED_LISTENERS=BROKER://%s:9092
exec /etc/kafka/docker/run
`

// Kafka starts a single broker and returns its address.
func Kafka(ctx context.Context, wg *sync.WaitGroup) (kafkaUrl string, err error) {
	if transport, ok := kafka.DefaultTransport.(*kafka.Transport); ok {
		transport.CloseIdleConnections()
	}
	c, err := startContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:      "apache/kafka:3.9.1",
			Tmpfs:      map[string]string{},
			Entrypoint: []string{"sh"},
			Cmd:        []string{"-c", "while [ ! -f " + kafkaStarterScript + " ]; do sleep 0.1; done; exec bash " + kafkaStarterScript},
			// no WaitingFor: the broker starts only after the hook below has copied the script
			LifecycleHooks: []testcontainers.ContainerLifecycleHooks{{
				PostStarts: []testcontainers.ContainerHook{
					func(ctx context.Context, c testcontainers.Container) error {
						ip, err := c.ContainerIP(ctx)
						if err != nil {
							return fmt.Errorf("kafka container ip: %w", err)
						}
						if err = c.CopyToContainer(ctx, []byte(fmt.Sprintf(kafkaStarterScriptContent, ip)), kafkaStarterScript, 0o755); err != nil {
							return fmt.Errorf("copy kafka starter script: %w", err)
						}
						return wait.ForLog("INFO Awaiting socket connections on").WaitUntilReady(ctx, c)
					},
				},
			}},
			Env: map[string]string{
				"KAFKA_HEAP_OPTS":                                "-Xmx256m -Xms256m",
				"KAFKA_NODE_ID":                                  "1",
				"CLUSTER_ID":                                     "IrzuggcFT-mWom7mj7PgtA",
				"KAFKA_PROCESS_ROLES":                            "controller,broker",
				"KAFKA_LISTENERS":                                "BROKER://:9092,CONTROLLER://:9093",
				"KAFKA_CONTROLLER_LISTENER_NAMES":                "CONTROLLER",
				"KAFKA_INTER_BROKER_LISTENER_NAME":               "BROKER",
				"KAFKA_LISTENER_SECURITY_PROTOCOL_MAP":           "CONTROLLER:PLAINTEXT,BROKER:PLAINTEXT",
				"KAFKA_CONTROLLER_QUORUM_VOTERS":                 "1@localhost:9093",
				"KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR":         "1",
				"KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR": "1",
				"KAFKA_TRANSACTION_STATE_LOG_MIN_ISR":            "1",
				"KAFKA_GROUP_INITIAL_REBALANCE_DELAY_MS":         "0",
				"KAFKA_NUM_PARTITIONS":                           "1",
			},
		},
		Started: true,
	})
	if c != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-ctx.Done()
			log.Println("DEBUG: remove container kafka", c.Terminate(context.Background()))
		}()
	}
	if err != nil {
		return "", err
	}
	ip, err := c.ContainerIP(ctx)
	if err != nil {
		return "", err
	}
	kafkaUrl = ip + ":9092"
	deadline := time.Now().Add(time.Minute)
	for {
		if err = tryKafkaConn(kafkaUrl); err == nil {
			return kafkaUrl, nil
		}
		if time.Now().After(deadline) {
			return kafkaUrl, err
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func tryKafkaConn(kafkaUrl string) error {
	conn, err := kafka.Dial("tcp", kafkaUrl)
	if err != nil {
		return err
	}
	defer conn.Close()
	brokers, err := conn.Brokers()
	if err != nil {
		return err
	}
	if len(brokers) == 0 {
		return errors.New("missing brokers")
	}
	return nil
}

// CreateTopics creates the topics and returns when each of them has a leader.
func CreateTopics(kafkaUrl string, topics ...string) error {
	conn, err := kafka.Dial("tcp", kafkaUrl)
	if err != nil {
		return err
	}
	defer conn.Close()
	configs := []kafka.TopicConfig{}
	for _, topic := range topics {
		configs = append(configs, kafka.TopicConfig{Topic: topic, NumPartitions: 1, ReplicationFactor: 1})
	}
	if err = conn.CreateTopics(configs...); err != nil {
		return err
	}
	deadline := time.Now().Add(time.Minute)
	for _, topic := range topics {
		for {
			err = topicHasLeader(kafkaUrl, topic)
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("topic %v has no leader: %w", topic, err)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	return nil
}

func topicHasLeader(kafkaUrl string, topic string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	leader, err := kafka.DialLeader(ctx, "tcp", kafkaUrl, topic, 0)
	if err != nil {
		return err
	}
	defer leader.Close()
	_, err = leader.ReadLastOffset()
	return err
}

// MongoReplicaSet starts a one-node replica set, which change streams need, and returns its connection url.
// The ttl monitor of the server runs every second, so retention can be tested without waiting a minute.
func MongoReplicaSet(ctx context.Context, wg *sync.WaitGroup) (mongoUrl string, err error) {
	c, err := startContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image: "mongo:8.0",
			Cmd:   []string{"--replSet", "rs0", "--bind_ip_all", "--wiredTigerCacheSizeGB", "0.25", "--setParameter", "ttlMonitorSleepSecs=1"},
			// MongoDB 8 refuses to start on Linux 6.19 to 7.0.13 (SERVER-121912)
			Env: map[string]string{"GLIBC_TUNABLES": "glibc.pthread.rseq=1"},
			WaitingFor: wait.ForAll(
				wait.ForLog("Waiting for connections"),
				wait.ForListeningPort("27017/tcp"),
			),
			Tmpfs: map[string]string{"/data/db": "rw"},
		},
		Started: true,
	})
	if c != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-ctx.Done()
			log.Println("DEBUG: remove container mongo", c.Terminate(context.Background()))
		}()
	}
	if err != nil {
		return "", err
	}
	ip, err := c.ContainerIP(ctx)
	if err != nil {
		return "", err
	}
	code, out, err := c.Exec(ctx, []string{"mongosh", "--quiet", "--eval", fmt.Sprintf("rs.initiate({_id:'rs0',members:[{_id:0,host:'%s:27017'}]})", ip)})
	if err != nil {
		return "", err
	}
	if code != 0 {
		buf := new(strings.Builder)
		if out != nil {
			b := make([]byte, 4096)
			n, _ := out.Read(b)
			buf.Write(b[:n])
		}
		return "", fmt.Errorf("rs.initiate failed with %d: %s", code, buf.String())
	}
	mongoUrl = "mongodb://" + ip + ":27017/?directConnection=true"
	deadline := time.Now().Add(time.Minute)
	for {
		if err = waitPrimary(ctx, mongoUrl); err == nil {
			return mongoUrl, nil
		}
		if time.Now().After(deadline) {
			return mongoUrl, err
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func waitPrimary(ctx context.Context, mongoUrl string) error {
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(mongoUrl))
	if err != nil {
		return err
	}
	defer client.Disconnect(context.Background())
	var result struct {
		IsWritablePrimary bool `bson:"isWritablePrimary"`
	}
	if err = client.Database("admin").RunCommand(ctx, map[string]any{"hello": 1}).Decode(&result); err != nil {
		return err
	}
	if !result.IsWritablePrimary {
		return errors.New("not primary yet")
	}
	return nil
}
