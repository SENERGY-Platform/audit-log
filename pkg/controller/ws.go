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
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/SENERGY-Platform/audit-log/pkg/model"
	"github.com/SENERGY-Platform/audit-log/pkg/permissions"
)

// Message types of the websocket, in the style of device-waiting-room.
//
// client -> server: auth, filter
// server -> client: auth_ok, auth_request (token expired), filter_ok, entry, error
const (
	WsAuthType        = "auth"
	WsAuthOkType      = "auth_ok"
	WsAuthRequestType = "auth_request"
	WsFilterType      = "filter"
	WsFilterOkType    = "filter_ok"
	WsEntryType       = "entry"
	WsErrorType       = "error"
)

const (
	wsPingPeriod = 30 * time.Second
	wsPongWait   = 2*wsPingPeriod + 10*time.Second
	wsWriteWait  = 10 * time.Second
	// wsReadLimit is the largest message a client may send; auth and filter messages are far smaller
	wsReadLimit = 64 << 10
)

type WsIn struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

type WsOut struct {
	Type    string `json:"type"`
	Payload any    `json:"payload,omitempty"`
}

// WsFilter selects the entries a connection receives. Empty fields do not filter.
type WsFilter struct {
	ResourceTypes []string `json:"resource_type"`
	ResourceId    string   `json:"resource_id"`
	Actors        []string `json:"actor"`
	Actions       []string `json:"action"`
}

// wsSession is shared by the loop of the connection and the worker that checks live entries
type wsSession struct {
	mux     sync.Mutex
	subject permissions.Subject
	expires time.Time
	cache   *permissions.Cache
	filter  *WsFilter
	// everAuthenticated is set by the first valid auth message
	everAuthenticated bool
}

func (this *wsSession) authenticated(now time.Time) bool {
	return this.cache != nil && now.Before(this.expires)
}

// snapshot copies what a check of one entry needs. ok is false while the connection has no valid token or no filter.
func (this *wsSession) snapshot() (subject permissions.Subject, filter WsFilter, cache *permissions.Cache, ok bool) {
	this.mux.Lock()
	defer this.mux.Unlock()
	if this.filter == nil || !this.authenticated(time.Now()) {
		return permissions.Subject{}, WsFilter{}, nil, false
	}
	return this.subject, *this.filter, this.cache, true
}

// liveEntry is the result of the check worker: an entry the connection may send, or only the hint to look at the token
type liveEntry struct {
	entry *model.Entry
}

// HandleWs serves one connection until it ends. Entries of the change stream reach a connection only after it has sent a valid
// token and a filter, and only if the subject may see them (same rules as List). A connection whose token expires gets an
// auth_request and receives nothing until it sends a new token.
func (this *Controller) HandleWs(parent context.Context, conn *websocket.Conn) {
	defer conn.Close()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	conn.SetReadLimit(wsReadLimit)
	_ = conn.SetReadDeadline(time.Now().Add(wsPongWait))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(wsPongWait))
	})

	incoming := make(chan WsIn)
	go func() {
		defer close(incoming)
		for {
			msg := WsIn{}
			if err := conn.ReadJSON(&msg); err != nil {
				if !websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseNoStatusReceived, websocket.CloseGoingAway) {
					this.config.GetLogger().Debug("websocket read ended", "error", err)
				}
				return
			}
			select {
			case incoming <- msg:
			case <-ctx.Done():
				return
			}
		}
	}()

	subscription, entries := this.hub.Subscribe()
	defer this.hub.Unsubscribe(subscription)

	send := func(msg WsOut) bool {
		_ = conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
		if err := conn.WriteJSON(msg); err != nil {
			this.config.GetLogger().Debug("websocket write failed", "error", err)
			return false
		}
		return true
	}

	session := &wsSession{}
	// requestAuth tells the client that its token has expired, if it has. It returns false if the connection should end.
	requestAuth := func() bool {
		session.mux.Lock()
		expired := session.cache != nil && !session.authenticated(time.Now())
		if expired {
			session.cache = nil
			session.filter = nil
		}
		session.mux.Unlock()
		if !expired {
			return true
		}
		return send(WsOut{Type: WsAuthRequestType})
	}

	// The permission check of live entries runs in its own goroutine, so a slow permissions-v2 delays only the entries
	// (each call ends after permissions.CheckTimeout) and not pings, auth messages or the end of the connection.
	live := make(chan liveEntry, 16)
	go func() {
		defer close(live)
		for {
			var entry model.Entry
			select {
			case <-ctx.Done():
				return
			case e, ok := <-entries:
				if !ok {
					// the connection lagged behind, the client has to reconnect and ask for what it missed
					return
				}
				entry = e
			}
			result := liveEntry{}
			if subject, filter, cache, ok := session.snapshot(); ok && matches(filter, subject, entry) {
				visible, err := this.checker.Visible(ctx, subject, []model.Entry{entry}, cache)
				if err != nil {
					this.config.GetLogger().Warn("unable to check permissions of live entry, entry is not sent", "error", err)
				} else if visible[0] {
					result.entry = &entry
				}
			}
			select {
			case live <- result:
			case <-ctx.Done():
				return
			}
		}
	}()

	authTimeout := time.NewTimer(this.config.WsAuthTimeout.Duration)
	defer authTimeout.Stop()
	ping := time.NewTicker(wsPingPeriod)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-authTimeout.C:
			session.mux.Lock()
			authenticated := session.everAuthenticated
			session.mux.Unlock()
			if !authenticated {
				_ = conn.WriteControl(websocket.CloseMessage,
					websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "authentication timeout"), time.Now().Add(wsWriteWait))
				return
			}
		case <-ping.C:
			_ = conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
			if err := conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
			if !requestAuth() {
				return
			}
		case msg, ok := <-incoming:
			if !ok {
				return
			}
			if (msg.Type != WsAuthType && !requestAuth()) || !this.handleWsMessage(session, msg, send) {
				return
			}
		case result, ok := <-live:
			if !ok {
				return
			}
			if !requestAuth() {
				return
			}
			if result.entry == nil {
				continue
			}
			// the token may have expired while the check ran
			if _, _, _, ok := session.snapshot(); !ok {
				continue
			}
			if !send(WsOut{Type: WsEntryType, Payload: *result.entry}) {
				return
			}
		}
	}
}

// handleWsMessage returns false if the connection should end
func (this *Controller) handleWsMessage(session *wsSession, msg WsIn, send func(WsOut) bool) bool {
	switch msg.Type {
	case WsAuthType:
		var tokenStr string
		if err := json.Unmarshal(msg.Payload, &tokenStr); err != nil || tokenStr == "" {
			return send(WsOut{Type: WsErrorType, Payload: "payload must be a token string"})
		}
		token, err := this.validator(tokenStr)
		if err != nil {
			return send(WsOut{Type: WsErrorType, Payload: "invalid auth token"})
		}
		expires, err := expiryOf(tokenStr)
		if err != nil || !time.Now().Before(expires) {
			return send(WsOut{Type: WsErrorType, Payload: "expired auth token"})
		}
		subject := SubjectOf(token)
		session.mux.Lock()
		if session.subject.UserId != subject.UserId {
			session.filter = nil
		}
		session.subject = subject
		session.expires = expires
		session.cache = this.checker.UserCache(subject)
		session.everAuthenticated = true
		session.mux.Unlock()
		return send(WsOut{Type: WsAuthOkType})
	case WsFilterType:
		session.mux.Lock()
		authenticated := session.authenticated(time.Now())
		session.mux.Unlock()
		if !authenticated {
			return send(WsOut{Type: WsErrorType, Payload: "authentication required"})
		}
		filter := WsFilter{}
		if len(msg.Payload) > 0 {
			if err := json.Unmarshal(msg.Payload, &filter); err != nil {
				return send(WsOut{Type: WsErrorType, Payload: "invalid filter"})
			}
		}
		session.mux.Lock()
		session.filter = &filter
		session.mux.Unlock()
		return send(WsOut{Type: WsFilterOkType})
	default:
		this.config.GetLogger().Debug("unknown websocket message, ignored", "type", msg.Type)
		return true
	}
}

func matches(filter WsFilter, subject permissions.Subject, entry model.Entry) bool {
	if len(filter.ResourceTypes) > 0 && !slices.Contains(filter.ResourceTypes, entry.Resource.Type) {
		return false
	}
	if filter.ResourceId != "" && filter.ResourceId != entry.Resource.Id {
		return false
	}
	if len(filter.Actions) > 0 && !slices.Contains(filter.Actions, entry.Action) {
		return false
	}
	if len(filter.Actors) > 0 {
		actors := make([]string, len(filter.Actors))
		for i, actor := range filter.Actors {
			actors[i] = actor
			if actor == ActorMe {
				actors[i] = subject.UserId
			}
		}
		if !slices.Contains(actors, entry.Actor.Id) {
			return false
		}
	}
	return true
}

// expiryOf reads the exp claim. The signature is not checked here, the token has been validated before.
func expiryOf(token string) (time.Time, error) {
	token = strings.TrimSpace(token)
	if len(token) > 7 && strings.EqualFold(token[:7], "bearer ") {
		token = token[7:]
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, errors.New("malformed token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return time.Time{}, err
	}
	claims := struct {
		Exp int64 `json:"exp"`
	}{}
	if err = json.Unmarshal(payload, &claims); err != nil {
		return time.Time{}, err
	}
	if claims.Exp == 0 {
		return time.Time{}, errors.New("token has no exp claim")
	}
	return time.Unix(claims.Exp, 0), nil
}
