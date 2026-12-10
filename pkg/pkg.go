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
package pkg

import (
	"context"
	"sync"

	permissions "github.com/SENERGY-Platform/permissions-v2/pkg/client"
	"github.com/SENERGY-Platform/service-commons/pkg/jwt"

	"github.com/SENERGY-Platform/audit-log/pkg/api"
	"github.com/SENERGY-Platform/audit-log/pkg/configuration"
	"github.com/SENERGY-Platform/audit-log/pkg/consumer"
	"github.com/SENERGY-Platform/audit-log/pkg/controller"
	"github.com/SENERGY-Platform/audit-log/pkg/database"
	permissionschecker "github.com/SENERGY-Platform/audit-log/pkg/permissions"
)

// Start runs the service until ctx is done. The returned WaitGroup ends when everything has stopped.
func Start(ctx context.Context, config configuration.Config) (*sync.WaitGroup, error) {
	wg := &sync.WaitGroup{}
	_, err := StartWithAddress(ctx, wg, config)
	return wg, err
}

// StartWithAddress is Start for callers that need the address of the api, e.g. tests with port 0.
func StartWithAddress(ctx context.Context, wg *sync.WaitGroup, config configuration.Config) (addr string, err error) {
	db, err := database.New(ctx, config)
	if err != nil {
		return "", err
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-ctx.Done()
		if err := db.Disconnect(); err != nil {
			config.GetLogger().Warn("unable to disconnect from mongodb", "error", err)
		}
	}()
	if err = db.EnsureIndexes(ctx, config.Retention.Duration); err != nil {
		return "", err
	}

	hub := controller.NewHub()
	certProvider := &jwt.KeycloakCertProvider{CertUrl: config.KeycloakCertUrl}
	ctrl := controller.New(config, db, permissionschecker.NewWithCacheTtl(permissions.New(config.PermissionsUrl), config.PermissionCacheTtl.Duration), hub, func(token string) (jwt.Token, error) {
		return jwt.ParseWithValidation(certProvider, token)
	})

	// the change stream is opened before the consumer starts, so no entry written by this replica is missed by its connections
	if err = db.Watch(ctx, wg, ctrl.Publish); err != nil {
		return "", err
	}
	if err = consumer.Start(ctx, wg, config, db); err != nil {
		return "", err
	}
	return api.Start(ctx, wg, config, ctrl)
}
