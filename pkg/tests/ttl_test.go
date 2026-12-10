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
	"context"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"

	"github.com/SENERGY-Platform/audit-log/pkg/database"
	"github.com/SENERGY-Platform/audit-log/pkg/model"
)

func ttlOf(t *testing.T, collection *mongo.Collection) (seconds int64, exists bool) {
	t.Helper()
	cursor, err := collection.Indexes().List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var indexes []struct {
		Name               string `bson:"name"`
		ExpireAfterSeconds *int64 `bson:"expireAfterSeconds"`
	}
	if err = cursor.All(context.Background(), &indexes); err != nil {
		t.Fatal(err)
	}
	for _, index := range indexes {
		if index.ExpireAfterSeconds != nil && index.Name != database.IndexTtl {
			t.Errorf("only the retention index may expire entries: %v", index.Name)
		}
		if index.Name == database.IndexTtl {
			if index.ExpireAfterSeconds == nil {
				t.Fatal("retention index without expiry")
			}
			return *index.ExpireAfterSeconds, true
		}
	}
	return 0, false
}

func TestRetention(t *testing.T) {
	skipShort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	config := env.config
	config.MongoDatabase = "retention_test"
	db, err := database.New(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Disconnect()
	raw, err := mongo.Connect(ctx, options.Client().ApplyURI(env.mongoUrl))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Disconnect(context.Background())
	collection := raw.Database(config.MongoDatabase).Collection(config.MongoCollection)

	entry := func(id string, age time.Duration, offset int64) model.Entry {
		return model.Entry{
			Source: model.Source{Topic: "devices", Offset: offset}, Time: time.Now().Add(-age), ReceivedAt: time.Now(),
			Action: model.ActionUpdate, Resource: model.Resource{Type: "device", Id: id}, Cause: model.CauseDirect,
		}
	}
	has := func(id string) bool {
		n, err := collection.CountDocuments(ctx, bson.M{"resource.id": id})
		if err != nil {
			t.Fatal(err)
		}
		return n > 0
	}

	t.Run("unlimited by default: no ttl index, old entries stay", func(t *testing.T) {
		if err := db.EnsureIndexes(ctx, 0); err != nil {
			t.Fatal(err)
		}
		if _, exists := ttlOf(t, collection); exists {
			t.Error("ttl index without retention")
		}
		if err := db.Insert(ctx, entry("ancient-unlimited", 1000*time.Hour, 1)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Second)
		if !has("ancient-unlimited") {
			t.Error("entry was removed without retention")
		}
	})
	t.Run("retention creates the ttl index and mongodb removes old entries", func(t *testing.T) {
		if err := db.EnsureIndexes(ctx, time.Hour); err != nil {
			t.Fatal(err)
		}
		if seconds, exists := ttlOf(t, collection); !exists || seconds != 3600 {
			t.Errorf("ttl index: %v %v", seconds, exists)
		}
		if err := db.Insert(ctx, entry("old", 2*time.Hour, 2)); err != nil {
			t.Fatal(err)
		}
		if err := db.Insert(ctx, entry("recent", time.Minute, 3)); err != nil {
			t.Fatal(err)
		}
		eventually(t, "old entry is removed", func() bool { return !has("old") })
		if !has("recent") {
			t.Error("recent entry was removed")
		}
		if has("ancient-unlimited") {
			t.Log("note: entries older than the retention are removed when it is switched on")
		}
	})
	t.Run("another retention changes the index", func(t *testing.T) {
		if err := db.EnsureIndexes(ctx, 2*time.Hour); err != nil {
			t.Fatal(err)
		}
		if seconds, exists := ttlOf(t, collection); !exists || seconds != 7200 {
			t.Errorf("ttl index: %v %v", seconds, exists)
		}
		if err := db.EnsureIndexes(ctx, 2*time.Hour); err != nil {
			t.Fatalf("second start with the same retention: %v", err)
		}
	})
	t.Run("retention 0 removes the index and entries stay", func(t *testing.T) {
		if err := db.EnsureIndexes(ctx, 0); err != nil {
			t.Fatal(err)
		}
		if _, exists := ttlOf(t, collection); exists {
			t.Error("ttl index still exists")
		}
		if err := db.Insert(ctx, entry("old-again", 5*time.Hour, 4)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Second)
		if !has("old-again") {
			t.Error("entry was removed without retention")
		}
	})
}
