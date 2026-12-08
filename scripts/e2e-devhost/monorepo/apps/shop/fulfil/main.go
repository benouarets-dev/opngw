// The workflow `fulfil` (kind: workflow): for each order the shop's api started, it calls the api
// back over the private network (the URL from OPNGW_COMPONENTS, the SDK's mTLS client, a caller
// token for `api`), which charges the payment and marks the order fulfilled.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	opngw "github.com/benouarets-dev/opngw-sdk"
)

type params struct {
	Order string `json:"order"`
}

func fulfil(ctx context.Context, event opngw.WorkflowEvent, step *opngw.Step) (any, error) {
	var p params
	if err := event.Decode(&p); err != nil || p.Order == "" {
		return nil, opngw.NonRetryable(fmt.Errorf("params: %v", err))
	}
	return opngw.Do(step, "fulfil "+p.Order, func(ctx context.Context) (map[string]any, error) {
		return callAPI(ctx, http.MethodPost, "/orders/"+p.Order+"/fulfil")
	}, opngw.WithRetries(5, 2*time.Second, opngw.BackoffConstant))
}

// callAPI calls the api over the private network with this component's caller token.
func callAPI(ctx context.Context, method, path string) (map[string]any, error) {
	api, err := opngw.LookupComponent("api")
	if err != nil {
		return nil, err
	}
	client := http.DefaultClient
	if api.TLS {
		if client, err = opngw.MTLSHTTPClient("api"); err != nil {
			return nil, err
		}
	}
	token, err := opngw.CallerToken("api")
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, api.URL+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("authorization", opngw.CallerAuthorization(token))
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("api %s %s: HTTP %d %s", method, path, resp.StatusCode, body)
	}
	out := map[string]any{}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func main() {
	handler := &opngw.Invocations{
		Workflow: opngw.WorkflowFunc(fulfil),
		Next: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("fulfil"))
		}),
	}
	srv := &http.Server{Addr: ":8080", Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	log.Print("fulfil on :8080")
	log.Fatal(srv.ListenAndServe())
}
