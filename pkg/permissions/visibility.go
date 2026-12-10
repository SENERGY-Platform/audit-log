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
// Package permissions decides which entries a caller may see.
//
// Rules for callers without the admin role:
//   - the resource is known to permissions-v2 and the caller may read it: visible
//   - the resource is known and the caller may not read it: hidden, unless the caller is the actor of the entry
//     (the owner without read right sees nothing)
//   - the resource is unknown to permissions-v2 (deleted) or of a type it does not manage (meter-extractor-job):
//     visible only if the caller is the actor or the owner at the time of the change
//   - device types, protocols and the ontology are not managed by permissions-v2 and readable by every authenticated user
//     (device-repository does not check a token on GET for them): visible
//   - rights changes (action rights) are visible to the actor and to callers with the administrate right on the resource
//   - the actor of an entry always sees it
//
// Admins see everything.
package permissions

import (
	"context"
	"fmt"
	"sync"
	"time"

	permissions "github.com/SENERGY-Platform/permissions-v2/pkg/client"

	"github.com/SENERGY-Platform/audit-log/pkg/model"
)

// Client is the part of the permissions-v2 client that is used. The unknown ids are missing in the result.
type Client interface {
	CheckMultiplePermissionsContext(ctx context.Context, token string, topicId string, ids []string, permissions ...permissions.Permission) (access map[string]bool, err error, code int)
}

// maxIdsPerCheck keeps the query string of one check request short
const maxIdsPerCheck = 100

// CheckTimeout limits one call to permissions-v2, so a hanging service does not hold a request or a websocket connection
const CheckTimeout = 10 * time.Second

type Subject struct {
	UserId string
	Admin  bool
	// Token is the value of the Authorization header, used for the calls to permissions-v2
	Token string
}

type state int

const (
	stateUnknown state = iota
	stateAllowed
	stateDenied
)

type key struct {
	topic string
	id    string
	perm  permissions.Permission
}

// rightOf is the right a caller needs on the resource of an entry to see it
func rightOf(entry model.Entry) permissions.Permission {
	if entry.Action == model.ActionRights {
		return permissions.Administrate
	}
	return permissions.Read
}

// Cache remembers the answers of permissions-v2 for a while.
//
// A cache of a user (Checker.UserCache) lives across requests and websocket connections. It keeps only answers about known
// resources: a resource that is unknown now may be created a moment later. A request cache (Checker.RequestCache) sits on top
// of it and also remembers the unknown ones, so a deleted resource that occurs in 300 entries is asked once per request.
type Cache struct {
	ttl          time.Duration
	max          int // 0: no limit
	cacheUnknown bool
	parent       *Cache
	now          func() time.Time
	mux          sync.Mutex
	m            map[key]cacheEntry
}

type cacheEntry struct {
	state   state
	expires time.Time
}

func NewCache(ttl time.Duration) *Cache {
	return &Cache{ttl: ttl, now: time.Now, m: map[key]cacheEntry{}}
}

func (this *Cache) get(k key) (state, bool) {
	this.mux.Lock()
	e, ok := this.m[k]
	if ok && this.now().After(e.expires) {
		delete(this.m, k)
		ok = false
	}
	this.mux.Unlock()
	if ok {
		return e.state, true
	}
	if this.parent != nil {
		return this.parent.get(k)
	}
	return stateUnknown, false
}

func (this *Cache) set(k key, s state) {
	if s == stateUnknown && !this.cacheUnknown {
		return
	}
	if s != stateUnknown && this.parent != nil {
		this.parent.set(k, s)
	}
	this.mux.Lock()
	defer this.mux.Unlock()
	if this.max > 0 && len(this.m) >= this.max {
		if _, exists := this.m[k]; !exists {
			this.evict()
		}
	}
	this.m[k] = cacheEntry{state: s, expires: this.now().Add(this.ttl)}
}

// evict makes room: it drops the expired entries, and one arbitrary entry if none has expired. The caller holds the lock.
func (this *Cache) evict() {
	now := this.now()
	for k, e := range this.m {
		if now.After(e.expires) {
			delete(this.m, k)
		}
	}
	if len(this.m) < this.max {
		return
	}
	for k := range this.m {
		delete(this.m, k)
		return
	}
}

func (this *Cache) size() int {
	this.mux.Lock()
	defer this.mux.Unlock()
	return len(this.m)
}

const (
	// DefaultCacheTtl is how long the answer of permissions-v2 is reused across requests
	DefaultCacheTtl = 30 * time.Second
	// maxCacheEntriesPerUser and maxCachedUsers bound the memory of the caches across requests
	maxCacheEntriesPerUser = 10000
	maxCachedUsers         = 1000
)

// userCaches holds the cache of each user
type userCaches struct {
	ttl time.Duration
	mux sync.Mutex
	m   map[string]*Cache
}

func (this *userCaches) of(userId string) *Cache {
	if userId == "" {
		return NewCache(this.ttl)
	}
	this.mux.Lock()
	defer this.mux.Unlock()
	if c, ok := this.m[userId]; ok {
		return c
	}
	if len(this.m) >= maxCachedUsers {
		for id, c := range this.m {
			c.mux.Lock()
			c.evict()
			empty := len(c.m) == 0
			c.mux.Unlock()
			if empty {
				delete(this.m, id)
			}
		}
		if len(this.m) >= maxCachedUsers {
			for id := range this.m {
				delete(this.m, id)
				break
			}
		}
	}
	c := NewCache(this.ttl)
	c.max = maxCacheEntriesPerUser
	this.m[userId] = c
	return c
}

type Checker struct {
	client Client
	users  *userCaches
}

func New(client Client) *Checker {
	return NewWithCacheTtl(client, DefaultCacheTtl)
}

// NewWithCacheTtl sets how long answers are reused across requests and websocket connections of a user.
func NewWithCacheTtl(client Client, ttl time.Duration) *Checker {
	return &Checker{client: client, users: &userCaches{ttl: ttl, m: map[string]*Cache{}}}
}

// UserCache is the cache a user shares across requests and websocket connections. It never holds unknown resources.
func (this *Checker) UserCache(subject Subject) *Cache {
	return this.users.of(subject.UserId)
}

// RequestCache is a cache for one request on top of the user cache. Everything asked during the request is asked once,
// also the resources permissions-v2 does not know.
func (this *Checker) RequestCache(subject Subject) *Cache {
	c := NewCache(time.Hour)
	c.cacheUnknown = true
	c.parent = this.UserCache(subject)
	return c
}

// Visible tells for each entry whether the subject may see it. cache is optional.
// The permissions of all resources of the entries are asked in batches per topic.
func (this *Checker) Visible(ctx context.Context, subject Subject, entries []model.Entry, cache *Cache) ([]bool, error) {
	result := make([]bool, len(entries))
	if subject.Admin {
		for i := range result {
			result[i] = true
		}
		return result, nil
	}
	states, err := this.states(ctx, subject, entries, cache)
	if err != nil {
		return nil, err
	}
	for i, entry := range entries {
		result[i] = visible(subject, entry, states)
	}
	return result, nil
}

func visible(subject Subject, entry model.Entry, states map[key]state) bool {
	if isActor(subject, entry) {
		return true
	}
	if entry.Action == model.ActionRights {
		if topic, ok := model.PermissionsTopic(entry.Resource.Type); ok {
			return states[key{topic, entry.Resource.Id, permissions.Administrate}] == stateAllowed
		}
		return false
	}
	if model.IsPublic(entry.Resource.Type) {
		return true
	}
	if topic, ok := model.PermissionsTopic(entry.Resource.Type); ok {
		switch states[key{topic, entry.Resource.Id, permissions.Read}] {
		case stateAllowed:
			return true
		case stateDenied:
			return false
		}
	}
	return subject.UserId != "" && entry.OwnerId == subject.UserId
}

func isActor(subject Subject, entry model.Entry) bool {
	return subject.UserId != "" && entry.Actor.Id == subject.UserId
}

func (this *Checker) states(ctx context.Context, subject Subject, entries []model.Entry, cache *Cache) (map[key]state, error) {
	states := map[key]state{}
	missing := map[key][]string{}
	asked := map[key]bool{}
	for _, entry := range entries {
		topic, ok := model.PermissionsTopic(entry.Resource.Type)
		if !ok {
			continue
		}
		k := key{topic, entry.Resource.Id, rightOf(entry)}
		if isActor(subject, entry) {
			continue // the actor sees it without asking
		}
		if asked[k] {
			continue
		}
		asked[k] = true
		if cache != nil {
			if s, ok := cache.get(k); ok {
				states[k] = s
				continue
			}
		}
		missing[key{topic: topic, perm: k.perm}] = append(missing[key{topic: topic, perm: k.perm}], entry.Resource.Id)
	}
	for group, ids := range missing {
		for start := 0; start < len(ids); start += maxIdsPerCheck {
			chunk := ids[start:min(start+maxIdsPerCheck, len(ids))]
			callCtx, cancel := context.WithTimeout(ctx, CheckTimeout)
			access, err, code := this.client.CheckMultiplePermissionsContext(callCtx, subject.Token, group.topic, chunk, group.perm)
			cancel()
			if err != nil {
				return nil, fmt.Errorf("permissions check of topic %v failed (status %v): %w", group.topic, code, err)
			}
			for _, id := range chunk {
				k := key{group.topic, id, group.perm}
				allowed, known := access[id]
				switch {
				case !known:
					states[k] = stateUnknown
				case allowed:
					states[k] = stateAllowed
				default:
					states[k] = stateDenied
				}
				if cache != nil {
					cache.set(k, states[k])
				}
			}
		}
	}
	return states, nil
}
