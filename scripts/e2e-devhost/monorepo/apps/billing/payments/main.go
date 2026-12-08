// Billing's payments (protocol: grpc): a gRPC server on the Go standard library (HTTP/2 with prior
// knowledge, length-prefixed messages, grpc-status trailers, JSON codec). The shop's api reaches
// it through its service binding `payments`.
//
//	/billing.Payments/Charge {order}    → {receipt, by}
//	/billing.Payments/Token  {audience} → {token, by}: a caller token of this component for the
//	                                      audience (the e2e shows that the shop's api refuses it)
package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	opngw "github.com/benouarets-dev/opngw-sdk"
)

func main() {
	own, err := opngw.NewCallerIdentity(opngw.CallerIdentityOptions{}).ID()
	if err != nil {
		log.Printf("payments: no identity yet: %v", err)
	}
	methods := map[string]func(json.RawMessage) (any, error){
		"/billing.Payments/Charge": func(in json.RawMessage) (any, error) {
			var req struct {
				Order string `json:"order"`
			}
			if err := json.Unmarshal(in, &req); err != nil || req.Order == "" {
				return nil, fmt.Errorf("order required")
			}
			return map[string]string{"receipt": "paid-" + req.Order, "by": own}, nil
		},
		"/billing.Payments/Token": func(in json.RawMessage) (any, error) {
			var req struct {
				Audience string `json:"audience"`
			}
			if err := json.Unmarshal(in, &req); err != nil || req.Audience == "" {
				return nil, fmt.Errorf("audience required")
			}
			token, err := opngw.CallerToken(req.Audience)
			if err != nil {
				return nil, err
			}
			return map[string]string{"token": token, "by": own}, nil
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("POST /", func(w http.ResponseWriter, r *http.Request) {
		method, ok := methods[r.URL.Path]
		if !ok {
			trailersOnly(w, "12", "unknown method "+r.URL.Path)
			return
		}
		if r.ProtoMajor != 2 {
			http.Error(w, "gRPC needs HTTP/2", http.StatusHTTPVersionNotSupported)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil || len(body) < 5 || int(binary.BigEndian.Uint32(body[1:5])) != len(body)-5 {
			trailersOnly(w, "13", "malformed message")
			return
		}
		out, err := method(body[5:])
		if err != nil {
			trailersOnly(w, "3", err.Error())
			return
		}
		payload, _ := json.Marshal(out)
		frame := make([]byte, 5, 5+len(payload))
		binary.BigEndian.PutUint32(frame[1:], uint32(len(payload)))
		w.Header().Set("content-type", "application/grpc+json")
		w.Header().Set("trailer", "grpc-status, grpc-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(append(frame, payload...))
		w.Header().Set("grpc-status", "0")
		w.Header().Set("grpc-message", "")
	})
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{Addr: ":8080", Handler: mux, Protocols: protocols, ReadHeaderTimeout: 10 * time.Second}
	log.Print("payments (gRPC, h2c) on :8080")
	log.Fatal(srv.ListenAndServe())
}

// trailersOnly answers a failed call the way gRPC does: status in the headers, no message.
func trailersOnly(w http.ResponseWriter, status, message string) {
	w.Header().Set("content-type", "application/grpc+json")
	w.Header().Set("grpc-status", status)
	w.Header().Set("grpc-message", message)
	w.WriteHeader(http.StatusOK)
}
