# audit-log

Stores who changed what and when, with the state before the change, and serves it read-only.

- Consumes the resource topics of device-repository (including `RIGHTS` messages of permissions-v2),
  `device-command-executions` and `meter-extractor-applies` in the consumer group `audit-log`
  (first start at the latest offset) and writes one document per message to MongoDB (`audit_log.entries`).
- `GET /entries`, `GET /actors`, `GET /entries/ws`, `GET /doc` (swagger). Admins see all entries, everybody else only
  entries of resources they may read according to permissions-v2, and entries of deleted resources they acted on or owned.
  Device types, protocols and the ontology are not managed by permissions-v2 and readable by every logged-in user, so their entries are too.
  The actor of an entry always sees it, the owner without read right does not.
  `RIGHTS` entries need the administrate right on the resource (or being the actor).
  `GET /actors` reads at most `max_scan` entries and is cached per user for 60 s.
- The websocket closes a connection without a valid auth message after `ws_auth_timeout` (10 s) and refuses messages over 64 KiB.
  Calls to permissions-v2 end after 10 s. Each request asks permissions-v2 once per resource and right; the answers about known resources are
  reused per user for `permission_cache_ttl` (30 s) across requests and websocket connections.
- MongoDB has to be a replica set (the websocket reads a change stream).
- Retention: `retention` (e.g. `8760h`, `0` = unlimited) creates, changes or removes the TTL index `time_ttl` at start.
  Needed mongo privileges: `insert`, `find`, `changeStream`, `createIndex`, plus `collMod` and `dropIndex` for changing or removing the retention.
- Configuration: `config.json`, every field can be overridden by an environment variable (`KafkaUrl` -> `KAFKA_URL`).

## Tests

`go test -short ./...` runs the unit tests. `go test ./...` also starts Kafka and a single-node MongoDB replica set with testcontainers.
Under rootless Docker in WSL run the test binary in the network namespace of the daemon, see `pkg/tests/docker/docker.go`.

## Temporary

`go.mod` has a `replace` for `github.com/SENERGY-Platform/models/go` pointing to a local checkout, because `AuditInfo` is not released yet. Remove it once it is.
