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
// Package controller holds the read side: listing with visibility rules and the live feed.
package controller

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SENERGY-Platform/service-commons/pkg/jwt"
	"go.mongodb.org/mongo-driver/bson/primitive"

	"github.com/SENERGY-Platform/audit-log/pkg/configuration"
	"github.com/SENERGY-Platform/audit-log/pkg/database"
	"github.com/SENERGY-Platform/audit-log/pkg/model"
	"github.com/SENERGY-Platform/audit-log/pkg/permissions"
)

// ActorMe in an actor filter stands for the caller
const ActorMe = "me"

// scanBatchSize is how many entries are read before their permissions are asked
const scanBatchSize = 500

// ActorsCacheTtl is how long the actor list of a user is reused
const ActorsCacheTtl = 60 * time.Second

// TokenValidator checks signature and expiry of a token. The websocket needs it, because the token arrives in a message
// that no gateway has seen.
type TokenValidator func(token string) (jwt.Token, error)

type Controller struct {
	config    configuration.Config
	db        *database.Mongo
	checker   *permissions.Checker
	hub       *Hub
	validator TokenValidator

	actorsMux sync.Mutex
	actors    map[string]actorsCacheEntry
}

func New(config configuration.Config, db *database.Mongo, checker *permissions.Checker, hub *Hub, validator TokenValidator) *Controller {
	return &Controller{config: config, db: db, checker: checker, hub: hub, validator: validator, actors: map[string]actorsCacheEntry{}}
}

// SubjectOf builds the caller from a parsed token.
func SubjectOf(token jwt.Token) permissions.Subject {
	bearer := token.Jwt()
	if !strings.HasPrefix(strings.ToLower(bearer), "bearer ") {
		bearer = "Bearer " + bearer
	}
	return permissions.Subject{UserId: token.GetUserId(), Admin: token.IsAdmin(), Token: bearer}
}

func (this *Controller) resolve(subject permissions.Subject, q model.Query) model.Query {
	q.Actors = slices.Clone(q.Actors)
	for i, actor := range q.Actors {
		if actor == ActorMe {
			q.Actors[i] = subject.UserId
		}
	}
	return q
}

func (this *Controller) clamp(limit int) int {
	if limit <= 0 {
		return this.config.DefaultLimit
	}
	return min(limit, this.config.MaxLimit)
}

// List returns one page of the entries of a query that the subject may see.
//
// Admins are served by the database alone. For everyone else visibility depends on permissions-v2, so the entries
// of the query are read newest first, in batches, and checked; that includes the entries behind the requested page, which
// are needed for the total. At most MaxScan entries are read, then Truncated is set and Total counts what was seen.
// The usual queries of those callers (one resource, one actor) are small.
func (this *Controller) List(ctx context.Context, subject permissions.Subject, q model.Query, offset int, limit int) (model.EntryList, error) {
	q = this.resolve(subject, q)
	limit = this.clamp(limit)
	offset = max(offset, 0)
	if subject.Admin {
		entries, err := this.db.Find(ctx, q, int64(offset), int64(limit))
		if err != nil {
			return model.EntryList{}, err
		}
		total, err := this.db.Count(ctx, q)
		if err != nil {
			return model.EntryList{}, err
		}
		return model.EntryList{Entries: entries, Total: total}, nil
	}

	result := model.EntryList{Entries: []model.Entry{}}
	pageIds := []primitive.ObjectID{}
	// the answers of permissions-v2 are asked once per request, not once per batch
	cache := this.checker.RequestCache(subject)
	limited, err := this.db.Scan(ctx, q, scanBatchSize, this.config.MaxScan, func(batch []model.Entry) (bool, error) {
		visible, err := this.checker.Visible(ctx, subject, batch, cache)
		if err != nil {
			return false, err
		}
		for i, entry := range batch {
			if !visible[i] {
				continue
			}
			if result.Total >= int64(offset) && len(pageIds) < limit {
				pageIds = append(pageIds, entry.Id)
			}
			result.Total++
		}
		return true, nil
	})
	if err != nil {
		return model.EntryList{}, err
	}
	result.Truncated = limited
	// the scan reads entries without their large fields; only the delivered page is loaded in full
	result.Entries, err = this.db.FindByIds(ctx, pageIds)
	if err != nil {
		return model.EntryList{}, err
	}
	return result, nil
}

type actorsCacheEntry struct {
	actors  []model.ActorInfo
	expires time.Time
}

// Actors lists the actors of the entries the subject may see, ordered by name.
// It scans the newest entries like List does (at most MaxScan) and checks their visibility; the answer is kept per user
// for ActorsCacheTtl.
func (this *Controller) Actors(ctx context.Context, subject permissions.Subject) ([]model.ActorInfo, error) {
	if cached, ok := this.cachedActors(subject.UserId); ok {
		return cached, nil
	}
	actors := map[string]model.ActorInfo{}
	cache := this.checker.RequestCache(subject)
	_, err := this.db.Scan(ctx, model.Query{}, scanBatchSize, this.config.MaxScan, func(batch []model.Entry) (bool, error) {
		visible, err := this.checker.Visible(ctx, subject, batch, cache)
		if err != nil {
			return false, err
		}
		for i, entry := range batch {
			if !visible[i] || entry.Actor.Id == "" {
				continue
			}
			// newest entries come first, so the first name seen is the latest
			if _, ok := actors[entry.Actor.Id]; !ok {
				actors[entry.Actor.Id] = model.ActorInfo{Id: entry.Actor.Id, Name: entry.Actor.Name}
			}
		}
		return true, nil
	})
	if err != nil {
		return nil, fmt.Errorf("unable to check visibility: %w", err)
	}
	result := make([]model.ActorInfo, 0, len(actors))
	for _, actor := range actors {
		result = append(result, actor)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Name != result[j].Name {
			return result[i].Name < result[j].Name
		}
		return result[i].Id < result[j].Id
	})
	this.storeActors(subject.UserId, result)
	return result, nil
}

func (this *Controller) cachedActors(userId string) ([]model.ActorInfo, bool) {
	if userId == "" {
		return nil, false
	}
	this.actorsMux.Lock()
	defer this.actorsMux.Unlock()
	e, ok := this.actors[userId]
	if !ok || time.Now().After(e.expires) {
		delete(this.actors, userId)
		return nil, false
	}
	return e.actors, true
}

func (this *Controller) storeActors(userId string, actors []model.ActorInfo) {
	if userId == "" {
		return
	}
	this.actorsMux.Lock()
	defer this.actorsMux.Unlock()
	now := time.Now()
	for id, e := range this.actors { // drop expired entries so the map does not grow with every user ever seen
		if now.After(e.expires) {
			delete(this.actors, id)
		}
	}
	this.actors[userId] = actorsCacheEntry{actors: actors, expires: now.Add(ActorsCacheTtl)}
}

// Publish is the handler of the change stream
func (this *Controller) Publish(entry model.Entry) {
	this.hub.Publish(entry)
}
