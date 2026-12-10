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
// Package database stores audit entries in MongoDB.
//
// The service only inserts and reads. Entries are never updated or removed by it, retention is left to a TTL index.
package database

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"

	"github.com/SENERGY-Platform/audit-log/pkg/configuration"
	"github.com/SENERGY-Platform/audit-log/pkg/model"
)

const (
	IndexSourceUnique = "source_unique"
	IndexResource     = "resource_time"
	IndexActor        = "actor_time"
	IndexOwner        = "owner_time"
	// IndexTimeDesc serves the unfiltered list, which is sorted by time
	IndexTimeDesc = "time_desc"
	// IndexTtl is the retention. It is the only index that is created, changed and removed during operation.
	IndexTtl = "time_ttl"
)

type Mongo struct {
	client     *mongo.Client
	collection *mongo.Collection
	logger     *slog.Logger
}

func New(ctx context.Context, config configuration.Config) (*Mongo, error) {
	opts := options.Client().ApplyURI(config.MongoUrl).
		SetBSONOptions(&options.BSONOptions{DefaultDocumentM: true})
	if config.MongoUser != "" {
		opts.SetAuth(options.Credential{Username: config.MongoUser, Password: config.MongoPassword, AuthSource: config.MongoAuthSource})
	}
	client, err := mongo.Connect(ctx, opts)
	if err != nil {
		return nil, err
	}
	if err = client.Ping(ctx, nil); err != nil {
		_ = client.Disconnect(context.Background())
		return nil, err
	}
	return &Mongo{
		client:     client,
		collection: client.Database(config.MongoDatabase).Collection(config.MongoCollection),
		logger:     config.GetLogger(),
	}, nil
}

func (this *Mongo) Disconnect() error {
	return this.client.Disconnect(context.Background())
}

// EnsureIndexes creates the fixed indexes and brings the TTL index in line with retention.
// retention 0 removes the TTL index.
func (this *Mongo) EnsureIndexes(ctx context.Context, retention time.Duration) error {
	_, err := this.collection.Indexes().CreateMany(ctx, []mongo.IndexModel{
		{
			Keys:    bson.D{{Key: "source.topic", Value: 1}, {Key: "source.partition", Value: 1}, {Key: "source.offset", Value: 1}},
			Options: options.Index().SetUnique(true).SetName(IndexSourceUnique),
		},
		{
			Keys:    bson.D{{Key: "resource.type", Value: 1}, {Key: "resource.id", Value: 1}, {Key: "time", Value: -1}},
			Options: options.Index().SetName(IndexResource),
		},
		{
			Keys:    bson.D{{Key: "actor.id", Value: 1}, {Key: "time", Value: -1}},
			Options: options.Index().SetName(IndexActor),
		},
		{
			Keys:    bson.D{{Key: "owner_id", Value: 1}, {Key: "time", Value: -1}},
			Options: options.Index().SetName(IndexOwner),
		},
		{
			Keys:    bson.D{{Key: "time", Value: -1}},
			Options: options.Index().SetName(IndexTimeDesc),
		},
	})
	if err != nil {
		return fmt.Errorf("unable to create indexes: %w", err)
	}
	return this.ensureTtl(ctx, retention)
}

func (this *Mongo) ensureTtl(ctx context.Context, retention time.Duration) error {
	cursor, err := this.collection.Indexes().List(ctx)
	if err != nil {
		return err
	}
	var indexes []struct {
		Name               string `bson:"name"`
		ExpireAfterSeconds *int64 `bson:"expireAfterSeconds"`
	}
	if err = cursor.All(ctx, &indexes); err != nil {
		return err
	}
	exists := false
	var current int64
	for _, index := range indexes {
		if index.Name == IndexTtl {
			exists = true
			if index.ExpireAfterSeconds != nil {
				current = *index.ExpireAfterSeconds
			}
		}
	}
	seconds := int64(retention / time.Second)
	if retention > 0 && seconds == 0 {
		seconds = 1
	}
	switch {
	case retention <= 0 && !exists:
		return nil
	case retention <= 0 && exists:
		this.logger.Info("remove retention", "index", IndexTtl)
		_, err = this.collection.Indexes().DropOne(ctx, IndexTtl)
		return err
	case !exists:
		this.logger.Info("set retention, entries older than the retention are removed by mongodb", "retention", retention.String())
		_, err = this.collection.Indexes().CreateOne(ctx, mongo.IndexModel{
			Keys:    bson.D{{Key: "time", Value: 1}},
			Options: options.Index().SetName(IndexTtl).SetExpireAfterSeconds(int32(seconds)),
		})
		return err
	case current != seconds:
		this.logger.Info("change retention", "retention", retention.String())
		return this.collection.Database().RunCommand(ctx, bson.D{
			{Key: "collMod", Value: this.collection.Name()},
			{Key: "index", Value: bson.D{{Key: "name", Value: IndexTtl}, {Key: "expireAfterSeconds", Value: seconds}}},
		}).Err()
	default:
		return nil
	}
}

// Insert stores an entry. An entry of the same source (topic, partition, offset) is a redelivery and counts as stored.
func (this *Mongo) Insert(ctx context.Context, entry model.Entry) error {
	_, err := this.collection.InsertOne(ctx, entry)
	if err != nil && mongo.IsDuplicateKeyError(err) {
		return nil
	}
	return err
}

func filterOf(q model.Query) bson.M {
	filter := bson.M{}
	if len(q.ResourceTypes) > 0 {
		filter["resource.type"] = bson.M{"$in": q.ResourceTypes}
	}
	if q.ResourceId != "" {
		filter["resource.id"] = q.ResourceId
	}
	if len(q.Actors) > 0 {
		filter["actor.id"] = bson.M{"$in": q.Actors}
	}
	if len(q.Actions) > 0 {
		filter["action"] = bson.M{"$in": q.Actions}
	}
	timeFilter := bson.M{}
	if !q.From.IsZero() {
		timeFilter["$gte"] = q.From
	}
	if !q.To.IsZero() {
		timeFilter["$lte"] = q.To
	}
	if len(timeFilter) > 0 {
		filter["time"] = timeFilter
	}
	return filter
}

var sortNewestFirst = bson.D{{Key: "time", Value: -1}, {Key: "_id", Value: -1}}

// Find returns the entries of a query, newest first.
func (this *Mongo) Find(ctx context.Context, q model.Query, skip int64, limit int64) ([]model.Entry, error) {
	opts := options.Find().SetSort(sortNewestFirst).SetSkip(skip).SetLimit(limit)
	cursor, err := this.collection.Find(ctx, filterOf(q), opts)
	if err != nil {
		return nil, err
	}
	result := []model.Entry{}
	if err = cursor.All(ctx, &result); err != nil {
		return nil, err
	}
	return result, nil
}

func (this *Mongo) Count(ctx context.Context, q model.Query) (int64, error) {
	return this.collection.CountDocuments(ctx, filterOf(q))
}

// FindByIds returns the full entries with the given ids, in the order of ids. Ids that do not exist any more are skipped.
func (this *Mongo) FindByIds(ctx context.Context, ids []primitive.ObjectID) ([]model.Entry, error) {
	if len(ids) == 0 {
		return []model.Entry{}, nil
	}
	cursor, err := this.collection.Find(ctx, bson.M{"_id": bson.M{"$in": ids}})
	if err != nil {
		return nil, err
	}
	found := []model.Entry{}
	if err = cursor.All(ctx, &found); err != nil {
		return nil, err
	}
	byId := make(map[primitive.ObjectID]model.Entry, len(found))
	for _, entry := range found {
		byId[entry.Id] = entry
	}
	result := make([]model.Entry, 0, len(found))
	for _, id := range ids {
		if entry, ok := byId[id]; ok {
			result = append(result, entry)
		}
	}
	return result, nil
}

// scanProjection leaves out the large fields: the visibility of an entry does not depend on them.
var scanProjection = bson.M{"previous": 0, "current": 0, "details": 0}

// Scan reads the entries of a query newest first in batches until fn returns false, or the entries or maxEntries are exhausted.
// The entries come without previous, current and details; FindByIds loads them in full.
// It reports whether it stopped because of maxEntries.
func (this *Mongo) Scan(ctx context.Context, q model.Query, batchSize int, maxEntries int, fn func(batch []model.Entry) (more bool, err error)) (limited bool, err error) {
	cursor, err := this.collection.Find(ctx, filterOf(q), options.Find().SetSort(sortNewestFirst).SetBatchSize(int32(batchSize)).SetProjection(scanProjection))
	if err != nil {
		return false, err
	}
	defer cursor.Close(ctx)
	read := 0
	batch := make([]model.Entry, 0, batchSize)
	flush := func() (bool, error) {
		if len(batch) == 0 {
			return true, nil
		}
		more, err := fn(batch)
		batch = make([]model.Entry, 0, batchSize)
		return more, err
	}
	for cursor.Next(ctx) {
		if read >= maxEntries {
			more, err := flush()
			return more, err
		}
		entry := model.Entry{}
		if err = cursor.Decode(&entry); err != nil {
			return false, err
		}
		read++
		batch = append(batch, entry)
		if len(batch) == batchSize {
			more, err := flush()
			if err != nil || !more {
				return false, err
			}
		}
	}
	if err = cursor.Err(); err != nil {
		return false, err
	}
	_, err = flush()
	return false, err
}

// Watch delivers every entry inserted from now on to handler, by a change stream.
// Every replica of the service runs its own stream, so each of them sees all entries, whichever replica stored them.
// The first stream is opened before Watch returns. A broken stream is resumed from the last seen position.
func (this *Mongo) Watch(ctx context.Context, wg *sync.WaitGroup, handler func(model.Entry)) error {
	pipeline := mongo.Pipeline{{{Key: "$match", Value: bson.M{"operationType": "insert"}}}}
	stream, err := this.collection.Watch(ctx, pipeline)
	if err != nil {
		return fmt.Errorf("unable to open change stream (mongodb needs to be a replica set): %w", err)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		backoff := time.Second
		var token bson.Raw
		for {
			for stream.Next(ctx) {
				event := struct {
					FullDocument model.Entry `bson:"fullDocument"`
				}{}
				if err := stream.Decode(&event); err != nil {
					this.logger.Error("unable to decode change stream event", "error", err)
					continue
				}
				handler(event.FullDocument)
				token = stream.ResumeToken()
				backoff = time.Second
			}
			err := stream.Err()
			_ = stream.Close(context.Background())
			if ctx.Err() != nil {
				return
			}
			this.logger.Warn("change stream closed, reopen", "error", err, "wait", backoff.String())
			for {
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
				}
				opts := options.ChangeStream()
				if token != nil {
					opts.SetResumeAfter(token)
				}
				stream, err = this.collection.Watch(ctx, pipeline, opts)
				if err == nil {
					break
				}
				if errors.Is(err, context.Canceled) {
					return
				}
				token = nil // the position may be gone from the oplog
				backoff = min(backoff*2, time.Minute)
				this.logger.Warn("unable to reopen change stream", "error", err, "wait", backoff.String())
			}
		}
	}()
	return nil
}
