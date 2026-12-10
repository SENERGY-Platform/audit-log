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
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SENERGY-Platform/service-commons/pkg/jwt"
	golangjwt "github.com/golang-jwt/jwt/v5"
	"github.com/segmentio/kafka-go"

	"github.com/SENERGY-Platform/audit-log/pkg"
	"github.com/SENERGY-Platform/audit-log/pkg/configuration"
	"github.com/SENERGY-Platform/audit-log/pkg/model"
	"github.com/SENERGY-Platform/audit-log/pkg/tests/docker"
)

// shared by all tests: starting kafka and mongodb takes longer than the tests
var env *environment

type environment struct {
	config   configuration.Config
	mongoUrl string
	apiAddr  string // host:port
	keys     *testKeys
	perms    *permissionsMock
	writers  sync.Map
	probeId  atomic.Int64
}

func TestMain(m *testing.M) {
	flag.Parse()
	if testing.Short() {
		log.Println("skip integration tests in short mode")
		os.Exit(m.Run())
	}
	ctx, cancel := context.WithCancel(context.Background())
	wg := &sync.WaitGroup{}
	var err error
	env, err = newEnvironment(ctx, wg)
	code := 1
	if err != nil {
		log.Println("unable to start test environment:", err)
	} else {
		code = m.Run()
	}
	cancel()
	wg.Wait()
	os.Exit(code)
}

func newEnvironment(ctx context.Context, wg *sync.WaitGroup) (*environment, error) {
	e := &environment{}
	var err error
	if e.keys, err = newTestKeys(); err != nil {
		return nil, err
	}
	e.perms = newPermissionsMock()
	permsServer := httptest.NewServer(e.perms)
	certsServer := httptest.NewServer(http.HandlerFunc(e.keys.serveCerts))
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-ctx.Done()
		permsServer.Close()
		certsServer.Close()
	}()

	kafkaUrl, err := docker.Kafka(ctx, wg)
	if err != nil {
		return nil, err
	}
	if err = docker.CreateTopics(kafkaUrl, model.DefaultTopics()...); err != nil {
		return nil, err
	}
	if e.mongoUrl, err = docker.MongoReplicaSet(ctx, wg); err != nil {
		return nil, err
	}

	e.config = configuration.Default()
	e.config.Port = "0"
	e.config.LogLevel = "warn"
	e.config.KafkaUrl = kafkaUrl
	e.config.ConsumerGroup = "audit-log-test"
	e.config.MongoUrl = e.mongoUrl
	e.config.PermissionsUrl = permsServer.URL
	e.config.KeycloakCertUrl = certsServer.URL
	e.config.PermissionCacheTtl.Duration = 500 * time.Millisecond
	e.config.MaxScan = 1000
	e.config.WsAuthTimeout.Duration = 2 * time.Second

	addr, err := pkg.StartWithAddress(ctx, wg, e.config)
	if err != nil {
		return nil, err
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	e.apiAddr = "127.0.0.1:" + port
	return e, e.waitUntilConsuming(ctx)
}

// waitUntilConsuming sends probes until one arrives: a consumer group without offsets starts at the latest offset,
// so what is sent before the group has its partitions assigned is lost.
func (this *environment) waitUntilConsuming(ctx context.Context) error {
	deadline := time.Now().Add(90 * time.Second)
	admin := this.keys.token("probe-admin", "probe", []string{"admin"}, time.Now().Add(time.Hour))
	for time.Now().Before(deadline) {
		id := fmt.Sprintf("probe-%d", this.probeId.Add(1))
		if err := this.produce("locations", id, map[string]any{"command": "PUT", "id": id, "location": map[string]any{"id": id}}); err != nil {
			return err
		}
		for i := 0; i < 10; i++ {
			time.Sleep(200 * time.Millisecond)
			list := model.EntryList{}
			if code, err := this.get(admin, "/entries?resource_id="+id, &list); err == nil && code == 200 && len(list.Entries) > 0 {
				return nil
			}
		}
	}
	return fmt.Errorf("the service did not consume the probe messages")
}

func (this *environment) produce(topic string, key string, message map[string]any) error {
	value, err := json.Marshal(message)
	if err != nil {
		return err
	}
	w, _ := this.writers.LoadOrStore(topic, &kafka.Writer{
		Addr:         kafka.TCP(this.config.KafkaUrl),
		Topic:        topic,
		RequiredAcks: kafka.RequireAll,
		BatchTimeout: 5 * time.Millisecond,
	})
	return w.(*kafka.Writer).WriteMessages(context.Background(), kafka.Message{Key: []byte(key), Value: value})
}

func (this *environment) get(token string, path string, result any) (code int, err error) {
	req, err := http.NewRequest(http.MethodGet, "http://"+this.apiAddr+path, nil)
	if err != nil {
		return 0, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if result != nil && resp.StatusCode == 200 {
		err = json.NewDecoder(resp.Body).Decode(result)
	}
	return resp.StatusCode, err
}

// --- tokens

type testKeys struct {
	priv    *rsa.PrivateKey
	certDer []byte
}

const testKid = "test-kid"

func newTestKeys() (*testKeys, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "audit-log-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	return &testKeys{priv: priv, certDer: der}, nil
}

func (this *testKeys) serveCerts(w http.ResponseWriter, r *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
		"kid": testKid, "kty": "RSA", "alg": "RS256", "use": "sig",
		"x5c": []string{base64.StdEncoding.EncodeToString(this.certDer)},
	}}})
}

func (this *testKeys) token(sub string, name string, roles []string, exp time.Time) string {
	token := golangjwt.NewWithClaims(golangjwt.SigningMethodRS256, golangjwt.MapClaims{
		"sub":                sub,
		"preferred_username": name,
		"realm_access":       map[string]any{"roles": roles},
		"exp":                exp.Unix(),
	})
	token.Header["kid"] = testKid
	signed, err := token.SignedString(this.priv)
	if err != nil {
		panic(err)
	}
	return signed
}

func (this *testKeys) user(sub string) string {
	return this.token(sub, sub, []string{"user"}, time.Now().Add(time.Hour))
}

func (this *testKeys) admin() string {
	return this.token("admin-user", "admin", []string{"user", "admin"}, time.Now().Add(time.Hour))
}

// --- permissions-v2

// permissionsTopics are the topics device-repository registers in permissions-v2; every other topic answers 404 "unknown topic"
var permissionsTopics = []string{"devices", "hubs", "device-groups", "locations", "graphs", "things"}

// permissionsMock answers GET /check/{topic}?ids=a,b&permissions=r like permissions-v2: known resources with true or false,
// unknown resources are missing in the answer, unknown topics give 404. It models the rights r (read) and a (administrate).
type permissionsMock struct {
	mux   sync.Mutex
	known map[string]map[string]map[string]string // topic -> resource -> user id -> granted rights, e.g. "r" or "ra"
	// delay holds every answer back, to simulate a hanging service
	delay time.Duration
	calls []string // "topic permissions" of the checks that arrived
}

func newPermissionsMock() *permissionsMock {
	return &permissionsMock{known: map[string]map[string]map[string]string{}}
}

// set declares a resource that readers may read. Users that exist but are not listed may not.
func (this *permissionsMock) set(topic string, id string, readers ...string) {
	this.mux.Lock()
	defer this.mux.Unlock()
	if this.known[topic] == nil {
		this.known[topic] = map[string]map[string]string{}
	}
	this.known[topic][id] = map[string]string{}
	for _, reader := range readers {
		this.known[topic][id][reader] = "r"
	}
}

// setAdmin lets a user read and administrate a declared resource
func (this *permissionsMock) setAdmin(topic string, id string, user string) {
	this.mux.Lock()
	defer this.mux.Unlock()
	this.known[topic][id][user] = "ra"
}

func (this *permissionsMock) remove(topic string, id string) {
	this.mux.Lock()
	defer this.mux.Unlock()
	delete(this.known[topic], id)
}

func (this *permissionsMock) setDelay(d time.Duration) {
	this.mux.Lock()
	defer this.mux.Unlock()
	this.delay = d
}

// callsTo counts the checks of a topic
func (this *permissionsMock) callsTo(topic string) int {
	this.mux.Lock()
	defer this.mux.Unlock()
	n := 0
	for _, call := range this.calls {
		if strings.HasPrefix(call, topic+" ") {
			n++
		}
	}
	return n
}

// changed waits until the caches of the service have dropped what they know before a change of permissions
func (this *permissionsMock) changed() {
	time.Sleep(2 * env.config.PermissionCacheTtl.Duration)
}

func (this *permissionsMock) asked(topic string) bool {
	this.mux.Lock()
	defer this.mux.Unlock()
	for _, call := range this.calls {
		if strings.HasPrefix(call, topic+" ") {
			return true
		}
	}
	return false
}

func (this *permissionsMock) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token, err := jwt.Parse(r.Header.Get("Authorization"))
	if err != nil || !strings.HasPrefix(r.URL.Path, "/check/") {
		http.Error(w, "unexpected request", http.StatusBadRequest)
		return
	}
	right := r.URL.Query().Get("permissions")
	if right != "r" && right != "a" {
		http.Error(w, "only read and administrate are asked", http.StatusBadRequest)
		return
	}
	topic := strings.TrimPrefix(r.URL.Path, "/check/")
	this.mux.Lock()
	this.calls = append(this.calls, topic+" "+right)
	delay := this.delay
	this.mux.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	if !slices.Contains(permissionsTopics, topic) {
		http.Error(w, "unknown topic", http.StatusNotFound)
		return
	}
	this.mux.Lock()
	defer this.mux.Unlock()
	result := map[string]bool{}
	for _, id := range strings.Split(r.URL.Query().Get("ids"), ",") {
		if resource, ok := this.known[topic][id]; ok {
			result[id] = strings.Contains(resource[token.GetUserId()], right)
		}
	}
	_ = json.NewEncoder(w).Encode(result)
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timeout: %v", what)
}
