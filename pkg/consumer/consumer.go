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
// Package consumer reads the audit topics and stores one entry per message.
package consumer

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/SENERGY-Platform/service-commons/pkg/kafka"

	"github.com/SENERGY-Platform/audit-log/pkg/configuration"
	"github.com/SENERGY-Platform/audit-log/pkg/database"
	"github.com/SENERGY-Platform/audit-log/pkg/mapping"
)

// Start consumes config.Topics in the consumer group config.ConsumerGroup.
//
// The group starts at the latest offset when it has none. An offset is committed after the entry is stored, a
// message that cannot be stored is retried and not skipped. A redelivered message ends in the same entry
// (unique index on the source) and counts as stored. A message that can never be mapped is logged and skipped.
func Start(ctx context.Context, wg *sync.WaitGroup, config configuration.Config, db *database.Mongo) error {
	logger := config.GetLogger()
	return kafka.NewMultiConsumer(ctx, kafka.Config{
		KafkaUrl:      config.KafkaUrl,
		ConsumerGroup: config.ConsumerGroup,
		StartOffset:   kafka.LastOffset,
		Wg:            wg,
		OnError: func(err error) {
			logger.Error("kafka consumer is failing", "error", err)
		},
	}, config.Topics, Handler(ctx, logger, db))
}

// Handler stores the entry of one message.
func Handler(ctx context.Context, logger *slog.Logger, db *database.Mongo) func(delivery kafka.Message) error {
	return func(delivery kafka.Message) error {
		entry, err := mapping.Map(mapping.Message{
			Topic:     delivery.Topic,
			Partition: delivery.Partition,
			Offset:    delivery.Offset,
			Key:       delivery.Key,
			Value:     delivery.Value,
			Time:      delivery.Time,
		}, time.Now())
		if err != nil {
			if errors.Is(err, mapping.ErrUnmappable) {
				logger.Warn("skip message that is no audit entry", "error", err, "topic", delivery.Topic, "partition", delivery.Partition, "offset", delivery.Offset)
				return nil
			}
			return err
		}
		return db.Insert(ctx, entry)
	}
}
