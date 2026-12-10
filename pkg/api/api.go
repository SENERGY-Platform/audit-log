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
// Package api is the http surface of the audit log: reading entries, the list of actors and the live feed.
package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"

	gin_mw "github.com/SENERGY-Platform/gin-middleware"
	"github.com/SENERGY-Platform/go-service-base/struct-logger/attributes"
	"github.com/gin-gonic/gin"

	"github.com/SENERGY-Platform/audit-log/pkg/configuration"
	"github.com/SENERGY-Platform/audit-log/pkg/controller"
)

//go:generate go tool swag init --instanceName auditlog -o ../../docs --parseDependency -d . -g api.go

// Start binds the port before it returns, so a caller that continues after Start can send requests.
func Start(ctx context.Context, wg *sync.WaitGroup, config configuration.Config, ctrl *controller.Controller) (addr string, err error) {
	listener, err := net.Listen("tcp", ":"+config.Port)
	if err != nil {
		return "", err
	}
	server := &http.Server{Handler: New(ctx, config, ctrl)}
	wg.Add(2)
	go func() {
		defer wg.Done()
		config.GetLogger().Info("listening on " + listener.Addr().String())
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			config.GetLogger().Error("http server failed", "error", err)
		}
	}()
	go func() {
		defer wg.Done()
		<-ctx.Done()
		config.GetLogger().Info("api shutdown", "shutdown_return", server.Shutdown(context.Background()))
	}()
	return listener.Addr().String(), nil
}

// New builds the router.
//
// @title         Audit Log API
// @version       0.1
// @description   Who changed what and when, with the state before the change. Callers with the admin role see all entries, everybody else sees entries of resources they may read, and entries of deleted resources only if they were the actor or the owner.
// @license.name  Apache 2.0
// @license.url   http://www.apache.org/licenses/LICENSE-2.0.html
// @BasePath      /
// @securityDefinitions.apikey Bearer
// @in header
// @name Authorization
// @description Type "Bearer" followed by a space and JWT token.
func New(ctx context.Context, config configuration.Config, ctrl *controller.Controller) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	router := gin.New()
	logger := config.GetLogger()
	router.Use(gin_mw.StructRecoveryHandler(logger, gin_mw.DefaultRecoveryFunc))
	router.Use(gin_mw.StructLoggerHandler(logger, attributes.Provider, []string{"/health"}, nil))
	router.Use(gin_mw.ErrorHandler(func(error) int { return http.StatusInternalServerError }, ", "))

	router.GET("/health", func(gc *gin.Context) { gc.Status(http.StatusOK) })
	router.GET("/doc", doc)
	e := &endpoints{ctx: ctx, config: config, ctrl: ctrl}
	router.GET("/entries", e.list)
	router.GET("/actors", e.actors)
	router.GET("/entries/ws", e.ws)
	return router
}
