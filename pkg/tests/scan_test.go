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

	"github.com/SENERGY-Platform/audit-log/pkg/controller"
	"github.com/SENERGY-Platform/audit-log/pkg/database"
	"github.com/SENERGY-Platform/audit-log/pkg/model"
	"github.com/SENERGY-Platform/audit-log/pkg/permissions"

	permissionsclient "github.com/SENERGY-Platform/permissions-v2/pkg/client"
)

type allowAll struct{}

func (allowAll) CheckMultiplePermissionsContext(ctx context.Context, token string, topicId string, ids []string, p ...permissionsclient.Permission) (map[string]bool, error, int) {
	result := map[string]bool{}
	for _, id := range ids {
		result[id] = true
	}
	return result, nil, 200
}

func TestVisibilityScanIsBounded(t *testing.T) {
	skipShort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	config := env.config
	config.MongoDatabase = "scan_test"
	config.MaxScan = 4
	db, err := database.New(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Disconnect()
	for i := 0; i < 10; i++ {
		err = db.Insert(ctx, model.Entry{Source: model.Source{Topic: "devices", Offset: int64(i)}, Time: time.Now().Add(time.Duration(i) * time.Second),
			Resource: model.Resource{Type: "device", Id: "d"}, Action: model.ActionUpdate, Cause: model.CauseDirect})
		if err != nil {
			t.Fatal(err)
		}
	}
	ctrl := controller.New(config, db, permissions.New(allowAll{}), controller.NewHub(), nil)
	user := permissions.Subject{UserId: "u1", Token: "Bearer x"}

	list, err := ctrl.List(ctx, user, model.Query{}, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	if !list.Truncated || list.Total != 4 || len(list.Entries) != 2 {
		t.Errorf("a scan over the limit says so: %v %v %v", list.Truncated, list.Total, len(list.Entries))
	}
	admin := permissions.Subject{UserId: "a", Admin: true}
	list, err = ctrl.List(ctx, admin, model.Query{}, 0, 2)
	if err != nil || list.Truncated || list.Total != 10 {
		t.Errorf("admins are not limited: %v %v %v", err, list.Truncated, list.Total)
	}
}
