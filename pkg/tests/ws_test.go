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
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/SENERGY-Platform/audit-log/pkg/controller"
	"github.com/SENERGY-Platform/audit-log/pkg/model"
)

type wsClient struct {
	t        *testing.T
	conn     *websocket.Conn
	messages chan controller.WsIn
}

func dialWs(t *testing.T) *wsClient {
	t.Helper()
	conn, _, err := websocket.DefaultDialer.Dial("ws://"+env.apiAddr+"/entries/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	c := &wsClient{t: t, conn: conn, messages: make(chan controller.WsIn, 100)}
	// a read that times out breaks the connection of gorilla/websocket, so messages are pumped into a channel
	go func() {
		defer close(c.messages)
		for {
			msg := controller.WsIn{}
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
			c.messages <- msg
		}
	}()
	return c
}

func (this *wsClient) send(typ string, payload any) {
	this.t.Helper()
	if err := this.conn.WriteJSON(map[string]any{"type": typ, "payload": payload}); err != nil {
		this.t.Fatal(err)
	}
}

func (this *wsClient) read(timeout time.Duration) (typ string, payload json.RawMessage, ok bool) {
	this.t.Helper()
	select {
	case msg, ok := <-this.messages:
		if !ok {
			return "", nil, false
		}
		return msg.Type, msg.Payload, true
	case <-time.After(timeout):
		return "", nil, false
	}
}

func (this *wsClient) expect(want string) json.RawMessage {
	this.t.Helper()
	typ, payload, ok := this.read(10 * time.Second)
	if !ok || typ != want {
		this.t.Fatalf("expected message %q, got %q (%v) %s", want, typ, ok, payload)
	}
	return payload
}

func (this *wsClient) expectEntryOf(resourceId string) model.Entry {
	this.t.Helper()
	entry := model.Entry{}
	if err := json.Unmarshal(this.expect(controller.WsEntryType), &entry); err != nil {
		this.t.Fatal(err)
	}
	if entry.Resource.Id != resourceId {
		this.t.Fatalf("expected entry of %v, got %#v", resourceId, entry)
	}
	return entry
}

func (this *wsClient) login(token string, filter map[string]any) {
	this.t.Helper()
	this.send(controller.WsAuthType, token)
	this.expect(controller.WsAuthOkType)
	this.send(controller.WsFilterType, filter)
	this.expect(controller.WsFilterOkType)
}

func TestWebsocketAuthentication(t *testing.T) {
	skipShort(t)
	t.Run("filter before auth is refused", func(t *testing.T) {
		c := dialWs(t)
		c.send(controller.WsFilterType, map[string]any{})
		c.expect(controller.WsErrorType)
	})
	t.Run("invalid token is refused", func(t *testing.T) {
		c := dialWs(t)
		c.send(controller.WsAuthType, "not-a-token")
		c.expect(controller.WsErrorType)
		c.send(controller.WsAuthType, 5)
		c.expect(controller.WsErrorType)
	})
	t.Run("token signed by another key is refused", func(t *testing.T) {
		other, err := newTestKeys()
		if err != nil {
			t.Fatal(err)
		}
		c := dialWs(t)
		c.send(controller.WsAuthType, other.user("u1"))
		c.expect(controller.WsErrorType)
	})
	t.Run("expired token is refused", func(t *testing.T) {
		c := dialWs(t)
		c.send(controller.WsAuthType, env.keys.token("u1", "u1", []string{"user"}, time.Now().Add(-time.Minute)))
		c.expect(controller.WsErrorType)
	})
	t.Run("no entry before the filter is set", func(t *testing.T) {
		c := dialWs(t)
		c.send(controller.WsAuthType, env.keys.user("u1"))
		c.expect(controller.WsAuthOkType)
		id := newId("device")
		env.perms.set("devices", id, "u1")
		putDevice(t, id, "u1", "u1", time.Now())
		waitForEntries(t, id, 1)
		if typ, _, ok := c.read(time.Second); ok {
			t.Errorf("received %v", typ)
		}
	})
}

func TestWebsocketDeliversOnlyVisibleEntriesThatMatchTheFilter(t *testing.T) {
	skipShort(t)
	visible, denied, gone, other := newId("device"), newId("device"), newId("device"), newId("device")
	env.perms.set("devices", visible, "u1")
	env.perms.set("devices", other, "u1")
	env.perms.set("devices", denied) // known, u1 may not read

	t.Run("user", func(t *testing.T) {
		c := dialWs(t)
		c.login(env.keys.user("u1"), map[string]any{"resource_type": []string{"device"}})
		// entries of one topic arrive in order, so the entry after the hidden ones shows that they were left out
		putDevice(t, denied, "u2", "u2", time.Now())
		putDevice(t, gone, "u2", "u2", time.Now()) // unknown to permissions-v2, u1 is neither actor nor owner
		putDevice(t, visible, "u2", "u2", time.Now())
		c.expectEntryOf(visible)
		putDevice(t, gone, "u1", "u2", time.Now()) // u1 is the actor of an entry of an unknown resource
		c.expectEntryOf(gone)
	})
	t.Run("filter by resource id, also with me", func(t *testing.T) {
		c := dialWs(t)
		c.login(env.keys.user("u1"), map[string]any{"resource_id": other, "actor": []string{"me"}})
		putDevice(t, other, "u5", "x", time.Now())
		putDevice(t, visible, "u1", "x", time.Now())
		putDevice(t, other, "u1", "x", time.Now())
		if e := c.expectEntryOf(other); e.Actor.Id != "u1" {
			t.Errorf("%#v", e)
		}
	})
	t.Run("filter by type", func(t *testing.T) {
		c := dialWs(t)
		c.login(env.keys.user("u1"), map[string]any{"resource_type": []string{"device"}})
		hub := newId("hub")
		env.perms.set("hubs", hub, "u1")
		if err := env.produce("hubs", hub, map[string]any{"command": "PUT", "id": hub, "hub": map[string]any{"id": hub}, "audit": audit("u1", time.Now(), "r")}); err != nil {
			t.Fatal(err)
		}
		waitForEntries(t, hub, 1)
		putDevice(t, visible, "u1", "u1", time.Now())
		c.expectEntryOf(visible)
	})
	t.Run("admin receives everything", func(t *testing.T) {
		c := dialWs(t)
		c.login(env.keys.admin(), map[string]any{})
		putDevice(t, denied, "u2", "u2", time.Now())
		c.expectEntryOf(denied)
	})
}

func TestWebsocketRemembersPermissionsOnlyBrieflyPerConnection(t *testing.T) {
	skipShort(t)
	id, marker := newId("device"), newId("device")
	env.perms.set("devices", id, "u1")
	env.perms.set("devices", marker, "u1")
	c := dialWs(t)
	c.login(env.keys.user("u1"), map[string]any{})
	putDevice(t, id, "u2", "u2", time.Now())
	c.expectEntryOf(id)

	env.perms.set("devices", id) // u1 loses the read right
	env.perms.changed()
	putDevice(t, id, "u2", "u2", time.Now())
	putDevice(t, marker, "u2", "u2", time.Now())
	c.expectEntryOf(marker)
}

func TestWebsocketAsksForANewTokenWhenItExpires(t *testing.T) {
	skipShort(t)
	id := newId("device")
	env.perms.set("devices", id, "u1")
	c := dialWs(t)
	c.send(controller.WsAuthType, env.keys.token("u1", "u1", []string{"user"}, time.Now().Add(2*time.Second)))
	c.expect(controller.WsAuthOkType)
	c.send(controller.WsFilterType, map[string]any{})
	c.expect(controller.WsFilterOkType)
	time.Sleep(3 * time.Second)

	putDevice(t, id, "u2", "u2", time.Now())
	c.expect(controller.WsAuthRequestType)
	putDevice(t, id, "u2", "u2", time.Now())
	waitForEntries(t, id, 2)
	if typ, _, ok := c.read(time.Second); ok {
		t.Errorf("entry after expiry: %v", typ)
	}

	c.send(controller.WsAuthType, env.keys.user("u1"))
	c.expect(controller.WsAuthOkType)
	c.send(controller.WsFilterType, map[string]any{})
	c.expect(controller.WsFilterOkType)
	putDevice(t, id, "u2", "u2", time.Now())
	c.expectEntryOf(id)
}

func TestWebsocketClosesWithoutAuthMessage(t *testing.T) {
	skipShort(t)
	c := dialWs(t)
	// the connection ends by itself after ws_auth_timeout (set in the test environment), without any message from the client
	deadline := time.After(env.config.WsAuthTimeout.Duration + 10*time.Second)
	for {
		select {
		case _, ok := <-c.messages:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("connection without auth message was not closed")
		}
	}
}

func TestWebsocketRefusesHugeMessages(t *testing.T) {
	skipShort(t)
	c := dialWs(t)
	huge := strings.Repeat("a", 128<<10)
	_ = c.conn.WriteJSON(map[string]any{"type": controller.WsAuthType, "payload": huge})
	for {
		select {
		case _, ok := <-c.messages:
			if !ok {
				return
			}
		case <-time.After(10 * time.Second):
			t.Fatal("connection stayed open after a message over the read limit")
		}
	}
}

func TestWebsocketKeepsServingWhilePermissionsAreSlow(t *testing.T) {
	skipShort(t)
	id := newId("device")
	env.perms.set("devices", id, "u1")
	c := dialWs(t)
	c.login(env.keys.user("u1"), map[string]any{})
	env.perms.setDelay(2 * time.Second)
	defer env.perms.setDelay(0)
	putDevice(t, id, "u2", "u2", time.Now())
	time.Sleep(300 * time.Millisecond) // the check of the entry is now waiting for permissions-v2

	// the connection still answers new messages
	c.send(controller.WsFilterType, map[string]any{"resource_id": id})
	c.expect(controller.WsFilterOkType)
	c.expectEntryOf(id)
}
