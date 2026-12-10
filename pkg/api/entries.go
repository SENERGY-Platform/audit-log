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
package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/SENERGY-Platform/service-commons/pkg/jwt"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/swaggo/swag"

	_ "github.com/SENERGY-Platform/audit-log/docs"
	"github.com/SENERGY-Platform/audit-log/pkg/configuration"
	"github.com/SENERGY-Platform/audit-log/pkg/controller"
	"github.com/SENERGY-Platform/audit-log/pkg/model"
)

type endpoints struct {
	// ctx ends the websocket connections at shutdown, they are hijacked and not closed by the http server
	ctx    context.Context
	config configuration.Config
	ctrl   *controller.Controller
}

func doc(gc *gin.Context) {
	content, err := swag.ReadDoc("auditlog")
	if err != nil {
		gc.Status(http.StatusInternalServerError)
		return
	}
	// without host, so the developer docs service can set it
	content = strings.Replace(content, `"host": "",`, "", 1)
	gc.Data(http.StatusOK, "application/json; charset=utf-8", []byte(content))
}

func fail(gc *gin.Context, code int, message string) {
	gc.String(code, message)
}

// list godoc
// @Summary      list entries
// @Description  Entries newest first. Callers without the admin role get the entries they may see; Total counts those. For them the visibility check reads at most max_scan entries of the query, then truncated is true and total is a lower bound.
// @Tags         entries
// @Security     Bearer
// @Param        resource_type query []string false "resource type, may be repeated" collectionFormat(multi)
// @Param        resource_id   query string   false "resource id"
// @Param        actor         query []string false "id of the actor, may be repeated; me is the caller" collectionFormat(multi)
// @Param        action        query []string false "create, update, delete, rights, command, apply or resync, may be repeated" collectionFormat(multi)
// @Param        from          query string   false "earliest time, RFC 3339"
// @Param        to            query string   false "latest time, RFC 3339"
// @Param        limit         query int      false "page size, defaults to the configured default, capped by the configured maximum"
// @Param        offset        query int      false "offset of the page"
// @Produce      json
// @Success      200 {object} model.EntryList
// @Failure      400 {string} string
// @Failure      401 {string} string
// @Failure      500 {string} string
// @Router       /entries [get]
func (this *endpoints) list(gc *gin.Context) {
	token, err := jwt.Parse(gc.GetHeader("Authorization"))
	if err != nil {
		fail(gc, http.StatusUnauthorized, err.Error())
		return
	}
	q := model.Query{
		ResourceTypes: gc.QueryArray("resource_type"),
		ResourceId:    gc.Query("resource_id"),
		Actors:        gc.QueryArray("actor"),
		Actions:       gc.QueryArray("action"),
	}
	if q.From, err = parseTime(gc.Query("from")); err != nil {
		fail(gc, http.StatusBadRequest, "from: "+err.Error())
		return
	}
	if q.To, err = parseTime(gc.Query("to")); err != nil {
		fail(gc, http.StatusBadRequest, "to: "+err.Error())
		return
	}
	limit, err := parseInt(gc.Query("limit"))
	if err != nil {
		fail(gc, http.StatusBadRequest, "limit: "+err.Error())
		return
	}
	offset, err := parseInt(gc.Query("offset"))
	if err != nil {
		fail(gc, http.StatusBadRequest, "offset: "+err.Error())
		return
	}
	result, err := this.ctrl.List(gc.Request.Context(), controller.SubjectOf(token), q, offset, limit)
	if err != nil {
		this.config.GetLogger().Error("unable to list entries", "error", err)
		fail(gc, http.StatusInternalServerError, "unable to list entries")
		return
	}
	gc.JSON(http.StatusOK, result)
}

// actors godoc
// @Summary      list actors
// @Description  Actors of the entries the caller may see, with id and name. Meant as selection for the actor filter. Derived from the newest entries (at most max_scan) and cached per user for 60 seconds.
// @Tags         entries
// @Security     Bearer
// @Produce      json
// @Success      200 {array} model.ActorInfo
// @Failure      401 {string} string
// @Failure      500 {string} string
// @Router       /actors [get]
func (this *endpoints) actors(gc *gin.Context) {
	token, err := jwt.Parse(gc.GetHeader("Authorization"))
	if err != nil {
		fail(gc, http.StatusUnauthorized, err.Error())
		return
	}
	result, err := this.ctrl.Actors(gc.Request.Context(), controller.SubjectOf(token))
	if err != nil {
		this.config.GetLogger().Error("unable to list actors", "error", err)
		fail(gc, http.StatusInternalServerError, "unable to list actors")
		return
	}
	gc.JSON(http.StatusOK, result)
}

var upgrader = websocket.Upgrader{
	// the connection is authenticated by the token in its first message, not by cookies or the origin
	CheckOrigin: func(r *http.Request) bool { return true },
}

// ws godoc
// @Summary      live feed of new entries (websocket)
// @Description  Upgrades to a websocket. Messages are json objects {"type": ..., "payload": ...}. The first message of the client has to be {"type":"auth","payload":"<token>"}, answered by auth_ok or error. Then {"type":"filter","payload":{"resource_type":[],"resource_id":"","actor":[],"action":[]}} selects what is delivered (filter_ok); entries arrive only after a filter. The server sends {"type":"entry","payload":<entry>} for new entries the caller may see (same rules as GET /entries). When the token expires the server sends auth_request and stops until a new auth message arrives.
// @Tags         entries
// @Success      101
// @Router       /entries/ws [get]
func (this *endpoints) ws(gc *gin.Context) {
	conn, err := upgrader.Upgrade(gc.Writer, gc.Request, nil)
	if err != nil {
		this.config.GetLogger().Error("unable to upgrade http connection to websocket", "error", err)
		return
	}
	this.ctrl.HandleWs(this.ctx, conn)
}

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339, s)
}

func parseInt(s string) (int, error) {
	if s == "" {
		return 0, nil
	}
	return strconv.Atoi(s)
}
