// Package wire is a gRPC client on the Go standard library: unary calls over HTTP/2 with prior
// knowledge (h2c), length-prefixed messages and the grpc-status trailer, with a JSON codec
// (content-type application/grpc+json), so the e2e builds need no generated code.
package wire

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Client calls one gRPC server.
type Client struct {
	base string
	http *http.Client
}

// NewClient talks HTTP/2 with prior knowledge to base (http://host:port).
func NewClient(base string) *Client {
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	return &Client{base: strings.TrimRight(base, "/"), http: &http.Client{Transport: &http.Transport{Protocols: protocols}}}
}

// Error is a call that ended with a grpc-status other than 0.
type Error struct {
	Status  string
	Message string
}

func (e *Error) Error() string { return fmt.Sprintf("grpc-status %s: %s", e.Status, e.Message) }

// Call sends in to method (/package.Service/Method) and decodes the answer into out.
func (c *Client) Call(ctx context.Context, method string, in, out any) error {
	payload, err := json.Marshal(in)
	if err != nil {
		return err
	}
	frame := make([]byte, 5, 5+len(payload))
	binary.BigEndian.PutUint32(frame[1:], uint32(len(payload)))
	frame = append(frame, payload...)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+method, bytes.NewReader(frame))
	if err != nil {
		return err
	}
	req.Header.Set("content-type", "application/grpc+json")
	req.Header.Set("te", "trailers")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 {
		return fmt.Errorf("answered over %s, not HTTP/2", resp.Proto)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	// Trailers are known once the body is read; a trailers-only answer has them as headers.
	status := resp.Trailer.Get("grpc-status")
	message := resp.Trailer.Get("grpc-message")
	if status == "" {
		status, message = resp.Header.Get("grpc-status"), resp.Header.Get("grpc-message")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if status == "" {
		return fmt.Errorf("no grpc-status trailer")
	}
	if status != "0" {
		return &Error{Status: status, Message: message}
	}
	if len(body) < 5 {
		return fmt.Errorf("no message in the answer")
	}
	n := binary.BigEndian.Uint32(body[1:5])
	if int(n) != len(body)-5 {
		return fmt.Errorf("message of %d bytes in a frame of %d", len(body)-5, n)
	}
	return json.Unmarshal(body[5:], out)
}
