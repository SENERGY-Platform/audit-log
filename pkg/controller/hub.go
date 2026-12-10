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
package controller

import (
	"sync"

	"github.com/SENERGY-Platform/audit-log/pkg/model"
)

// hubBuffer is how many entries a connection may lag behind before it is dropped
const hubBuffer = 1024

// Hub hands the entries of the change stream to the websocket connections of this replica.
type Hub struct {
	mux  sync.Mutex
	next uint64
	subs map[uint64]chan model.Entry
}

func NewHub() *Hub {
	return &Hub{subs: map[uint64]chan model.Entry{}}
}

// Subscribe returns the channel of new entries. The channel is closed by Unsubscribe or if the subscriber lags too far behind.
func (this *Hub) Subscribe() (id uint64, entries <-chan model.Entry) {
	this.mux.Lock()
	defer this.mux.Unlock()
	this.next++
	ch := make(chan model.Entry, hubBuffer)
	this.subs[this.next] = ch
	return this.next, ch
}

func (this *Hub) Unsubscribe(id uint64) {
	this.mux.Lock()
	defer this.mux.Unlock()
	if ch, ok := this.subs[id]; ok {
		delete(this.subs, id)
		close(ch)
	}
}

// Publish never blocks: a subscriber with a full buffer is removed, its connection ends and the client has to reconnect.
func (this *Hub) Publish(entry model.Entry) {
	this.mux.Lock()
	defer this.mux.Unlock()
	for id, ch := range this.subs {
		select {
		case ch <- entry:
		default:
			delete(this.subs, id)
			close(ch)
		}
	}
}
