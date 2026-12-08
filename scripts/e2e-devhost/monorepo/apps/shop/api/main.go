// The shop's API (kind: api, no route): orders in the SQLite database `orders`, the workflow
// `fulfil` started for each order, payments charged over the service binding `payments` with
// gRPC. Every call but /healthz needs a caller token (verifyCaller, callers in opngw.yaml); with
// `mtls: optional` it serves TLS with the component's identity.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	opngw "github.com/benouarets-dev/opngw-sdk"

	"e2e/shop/wire"
)

// version is what GET /version answers; the second push of the e2e changes it.
const version = "v1"

type server struct {
	db       *opngw.SQLite
	flow     *opngw.WorkflowBinding
	payments *wire.Client
}

func main() {
	env, err := opngw.FromEnv()
	must(err)
	db, err := env.SQLite("orders")
	must(err)
	flow, err := env.Workflow("fulfilment")
	must(err)
	s := &server{db: db, flow: flow, payments: wire.NewClient("http://payments")}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	for {
		_, err = db.Exec(ctx, `CREATE TABLE IF NOT EXISTS orders (id TEXT PRIMARY KEY, item TEXT NOT NULL,
			status TEXT NOT NULL, receipt TEXT, caller TEXT, created_at TEXT NOT NULL)`)
		if err == nil || ctx.Err() != nil {
			break
		}
		log.Printf("orders table: %v (retrying)", err)
		time.Sleep(2 * time.Second)
	}
	cancel()
	must(err)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.Handle("GET /version", s.authorized(func(w http.ResponseWriter, _ *http.Request, _ opngw.Caller) {
		reply(w, http.StatusOK, map[string]any{"version": version})
	}))
	mux.Handle("POST /orders", s.authorized(s.create))
	mux.Handle("GET /orders/{id}", s.authorized(s.get))
	mux.Handle("POST /orders/{id}/fulfil", s.authorized(s.fulfil))
	mux.Handle("GET /probe/foreign", s.authorized(s.foreign))

	srv := &http.Server{Addr: ":8080", Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	mode, err := opngw.MTLS()
	must(err)
	if mode == opngw.MTLSOff {
		log.Printf("api %s on :8080 (plain HTTP)", version)
		must(srv.ListenAndServe())
		return
	}
	cfg, err := opngw.MTLSServerConfig()
	must(err)
	srv.TLSConfig = cfg
	log.Printf("api %s on :8080 (TLS, mTLS %s)", version, mode)
	must(srv.ListenAndServeTLS("", ""))
}

// authorized admits a request only with a caller token that verifyCaller accepts.
func (s *server) authorized(next func(http.ResponseWriter, *http.Request, opngw.Caller)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := opngw.ParseCallerAuthorization(r.Header.Get("authorization"))
		if !ok {
			reply(w, http.StatusUnauthorized, map[string]any{"error": "no caller token"})
			return
		}
		caller, err := opngw.VerifyCaller(token)
		if err != nil {
			reply(w, http.StatusForbidden, map[string]any{"error": err.Error()})
			return
		}
		next(w, r, caller)
	})
}

func (s *server) create(w http.ResponseWriter, r *http.Request, caller opngw.Caller) {
	var in struct {
		Item string `json:"item"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Item == "" {
		reply(w, http.StatusBadRequest, map[string]any{"error": "item required"})
		return
	}
	id := "o-" + random()
	_, err := s.db.Prepare(`INSERT INTO orders (id, item, status, caller, created_at) VALUES (?, ?, 'pending', ?, ?)`).
		Bind(id, in.Item, caller.Component, time.Now().UTC().Format(time.RFC3339Nano)).Run(r.Context())
	if err != nil {
		reply(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	instance, err := s.flow.Create(r.Context(), &opngw.WorkflowCreateOptions{ID: id, Params: map[string]string{"order": id}})
	if err != nil {
		reply(w, http.StatusInternalServerError, map[string]any{"error": "workflow: " + err.Error()})
		return
	}
	reply(w, http.StatusCreated, map[string]any{"id": id, "status": "pending", "workflow": instance.ID,
		"caller": caller.Component, "version": version})
}

func (s *server) get(w http.ResponseWriter, r *http.Request, _ opngw.Caller) {
	row, err := s.db.Prepare(`SELECT id, item, status, receipt, caller FROM orders WHERE id = ?`).
		Bind(r.PathValue("id")).First(r.Context())
	if err != nil {
		reply(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if row == nil {
		reply(w, http.StatusNotFound, map[string]any{"error": "no such order"})
		return
	}
	out := row.Map()
	out["version"] = version
	reply(w, http.StatusOK, out)
}

// fulfil is called back by the workflow: the payment is charged over the service binding, then
// the order is fulfilled.
func (s *server) fulfil(w http.ResponseWriter, r *http.Request, caller opngw.Caller) {
	id := r.PathValue("id")
	var receipt struct {
		Receipt string `json:"receipt"`
		By      string `json:"by"`
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := s.payments.Call(ctx, "/billing.Payments/Charge", map[string]string{"order": id}, &receipt); err != nil {
		reply(w, http.StatusBadGateway, map[string]any{"error": "payments: " + err.Error()})
		return
	}
	meta, err := s.db.Prepare(`UPDATE orders SET status = 'fulfilled', receipt = ? WHERE id = ?`).
		Bind(receipt.Receipt, id).Run(r.Context())
	if err != nil {
		reply(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if meta.Changes == 0 {
		reply(w, http.StatusNotFound, map[string]any{"error": "no such order"})
		return
	}
	reply(w, http.StatusOK, map[string]any{"id": id, "status": "fulfilled", "receipt": receipt.Receipt,
		"charged_by": receipt.By, "called_by": caller.Component})
}

// foreign asks billing's payments for a caller token addressed to this component and presents
// it here: verifyCaller must refuse it (billing is not in callers).
func (s *server) foreign(w http.ResponseWriter, r *http.Request, _ opngw.Caller) {
	own, err := opngw.NewCallerIdentity(opngw.CallerIdentityOptions{}).ID()
	if err != nil {
		reply(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	var issued struct {
		Token string `json:"token"`
		By    string `json:"by"`
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := s.payments.Call(ctx, "/billing.Payments/Token", map[string]string{"audience": own}, &issued); err != nil {
		reply(w, http.StatusBadGateway, map[string]any{"error": "payments: " + err.Error()})
		return
	}
	client, err := opngw.MTLSHTTPClient("api")
	if err != nil {
		reply(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	base := "https://api:8080"
	if c, err := opngw.LookupComponent("api"); err == nil && c.URL != "" {
		base = c.URL
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, base+"/orders", strings.NewReader(`{"item":"forged"}`))
	req.Header.Set("authorization", opngw.CallerAuthorization(issued.Token))
	resp, err := client.Do(req)
	if err != nil {
		reply(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	defer resp.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	reply(w, http.StatusOK, map[string]any{"status": resp.StatusCode, "body": body, "token_by": issued.By})
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func random() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func must(err error) {
	if err != nil {
		log.Fatalf("api: %v", err)
	}
}
