// Matrix application in Go of scripts/e2e-devhost.sh (opngw ADR-0121). Every matrix application
// (go, py, rs, ts and the isolate edge) answers the same routes on :8080 and defines the same
// class under its own name:
//
//	GET /healthz                          ok
//	GET /call/{ns}/{name}/{method}?args=[…] RPC on env.<ns>.getByName(name) → {"result": …}
//	GET /fetch/{ns}/{name}                the object's fetch of http://object/hello → its text
//	GET /ws/{ns}/{name}                   a WebSocket upgrade handed to the object
//
// The class (GoCounter here): increment(by) (key-value "count" plus a row in SQL table log),
// count() → {"kv", "rows"}, arm(ms), alarms(), alarm() counts in "alarms", relay(ns, name) →
// env.<ns>.getByName(name).increment(1) from inside the object, whoami() → {"language",
// "name"}, fetch → "go:<name>" or an accepted WebSocket (tag chat) that answers each message m
// with "go:m". The table is made in the constructor under blockConcurrencyWhile.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	opngw "github.com/benouarets-dev/opngw-sdk"
	"github.com/benouarets-dev/opngw-sdk/objects"
)

const language = "go"

// GoCounter is the matrix class.
type GoCounter struct {
	state *objects.State
	env   *opngw.Env
}

func newCounter(state *objects.State, env *opngw.Env) objects.DurableObject {
	c := &GoCounter{state: state, env: env}
	_ = state.BlockConcurrencyWhile(context.Background(), func(context.Context) error {
		_, err := state.Storage().SQL().Exec("CREATE TABLE IF NOT EXISTS log (n INTEGER)")
		return err
	})
	return c
}

func (c *GoCounter) Increment(by int) (int, error) {
	var n int
	if _, err := c.state.Storage().Get("count", &n); err != nil {
		return 0, err
	}
	n += by
	if err := c.state.Storage().Put("count", n); err != nil {
		return 0, err
	}
	if _, err := c.state.Storage().SQL().Exec("INSERT INTO log VALUES (?)", n); err != nil {
		return 0, err
	}
	return n, nil
}

func (c *GoCounter) Count() (map[string]any, error) {
	var n int
	if _, err := c.state.Storage().Get("count", &n); err != nil {
		return nil, err
	}
	cursor, err := c.state.Storage().SQL().Exec("SELECT count(*) AS rows FROM log")
	if err != nil {
		return nil, err
	}
	row, err := cursor.One()
	if err != nil {
		return nil, err
	}
	return map[string]any{"kv": n, "rows": row["rows"]}, nil
}

func (c *GoCounter) Arm(ms int) (int64, error) {
	at := time.Now().Add(time.Duration(ms) * time.Millisecond)
	return at.UnixMilli(), c.state.Storage().SetAlarm(at)
}

func (c *GoCounter) Alarms() (int, error) {
	var n int
	_, err := c.state.Storage().Get("alarms", &n)
	return n, err
}

func (c *GoCounter) Alarm(context.Context, objects.AlarmInfo) error {
	n, err := c.Alarms()
	if err != nil {
		return err
	}
	return c.state.Storage().Put("alarms", n+1)
}

func (c *GoCounter) Relay(ctx context.Context, ns, name string) (any, error) {
	namespace, err := c.env.DurableObject(ns)
	if err != nil {
		return nil, err
	}
	result, err := namespace.GetByName(name).Call(ctx, "increment", 1)
	if err != nil {
		return nil, err
	}
	var v any
	return v, result.Decode(&v)
}

func (c *GoCounter) Whoami() map[string]string {
	return map[string]string{"language": language, "name": c.state.ID().Name()}
}

func (c *GoCounter) Fetch(w http.ResponseWriter, r *http.Request) {
	if strings.EqualFold(r.Header.Get("upgrade"), "websocket") {
		if _, err := c.state.AcceptWebSocket(w, r, "chat"); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		return
	}
	fmt.Fprintf(w, "%s:%s", language, c.state.ID().Name())
}

func (c *GoCounter) WebSocketMessage(ctx context.Context, ws *objects.WebSocket, message any) error {
	text, _ := message.(string)
	return ws.Send(ctx, language+":"+text)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	env, err := opngw.FromEnv()
	if err != nil {
		log.Fatal(err)
	}
	classes := objects.New(env).Register("GoCounter", newCounter)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("GET /call/{ns}/{name}/{method}", func(w http.ResponseWriter, r *http.Request) {
		namespace, err := env.DurableObject(r.PathValue("ns"))
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
			return
		}
		var args []any
		if raw := r.URL.Query().Get("args"); raw != "" {
			if err := json.Unmarshal([]byte(raw), &args); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
		}
		result, err := namespace.GetByName(r.PathValue("name")).Call(r.Context(), r.PathValue("method"), args...)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]json.RawMessage{"result": result.Raw()})
	})
	mux.HandleFunc("GET /fetch/{ns}/{name}", func(w http.ResponseWriter, r *http.Request) {
		namespace, err := env.DurableObject(r.PathValue("ns"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://object/hello", nil)
		res, err := namespace.GetByName(r.PathValue("name")).Fetch(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer res.Body.Close()
		w.WriteHeader(res.StatusCode)
		_, _ = fmt.Fprint(w, readAll(res))
	})
	mux.HandleFunc("GET /ws/{ns}/{name}", func(w http.ResponseWriter, r *http.Request) {
		namespace, err := env.DurableObject(r.PathValue("ns"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		namespace.GetByName(r.PathValue("name")).ServeHTTP(w, r)
	})
	server := &http.Server{
		Addr:              ":8080",
		Handler:           &opngw.Invocations{Objects: classes, Next: mux},
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}

func readAll(res *http.Response) string {
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := res.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			return b.String()
		}
	}
}
