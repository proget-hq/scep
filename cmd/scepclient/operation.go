package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/go-kit/kit/log/level"
)

// The GET operations the API forwards: a caller that fetches the CA chain and
// the capabilities itself (to store the chain, to pick the pkiMessage
// algorithms of /v1/enroll) reaches the SCEP server from where the enrollment
// does, through the same network and proxy settings.
const (
	opGetCACert = "GetCACert"
	opGetCACaps = "GetCACaps"
)

// operationTimeout bounds one forwarded GET operation, or -api-timeout if
// that is shorter.
const operationTimeout = 15 * time.Second

// maxOperationResponseSize is what the client reads of a SCEP server answer
// (maxPayloadSize of the server package).
const maxOperationResponseSize = 2 << 20

// maxOperationRequestSize bounds the JSON body of an operation request: a URL
// and a CA identifier.
const maxOperationRequestSize = 64 << 10

// operationRequest is the body of POST /v1/cacert and POST /v1/cacaps.
type operationRequest struct {
	ServerURL string `json:"server_url"`
	// Message is the message parameter of the operation, the CA identifier;
	// left out of the request when empty.
	Message string `json:"message"`
}

// operationResponse is the answer of the SCEP server as it came, whatever its
// status: the caller judges it (status, content type, certificates).
type operationResponse struct {
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	// Location of a redirect, which is not followed.
	Location string `json:"location,omitempty"`
	// Body is the response body, base64 in JSON, at most
	// maxOperationResponseSize bytes.
	Body []byte `json:"body"`
	// Truncated is set when the body was longer than maxOperationResponseSize.
	Truncated bool `json:"truncated"`
}

// unreachableError is a SCEP server that took no request: a name did not
// resolve or the server accepted no connection. Through a proxy it is only a
// proxy name that did not resolve: the proxy hides the rest.
type unreachableError struct{ err error }

func (e *unreachableError) Error() string { return e.err.Error() }

func (e *unreachableError) Unwrap() error { return e.err }

// operationClient does not follow redirects: the caller is told where the
// server points instead. It uses the proxy of the environment, as the
// enrollment does.
var operationClient = &http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// operation serves a POST that sends the GET operation op to the SCEP server.
func (s *apiServer) operation(op string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeJSON(w, http.StatusMethodNotAllowed, errorResponse{Error: "method not allowed"})
			return
		}

		begin := time.Now()
		var req operationRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxOperationRequestSize))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			s.failOperation(w, op, req, begin, badRequest("invalid JSON body: %s", err))
			return
		}

		target, err := operationURL(req, op)
		if err != nil {
			s.failOperation(w, op, req, begin, err)
			return
		}

		timeout := operationTimeout
		if s.timeout < timeout {
			timeout = s.timeout
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()

		resp, err := forwardOperation(ctx, target)
		if err != nil {
			if ctx.Err() == context.DeadlineExceeded && r.Context().Err() == nil {
				err = &timeoutError{what: op, err: err, timeout: timeout}
			}
			s.failOperation(w, op, req, begin, err)
			return
		}

		level.Info(s.logger).Log(
			"msg", "forwarded",
			"op", op,
			"server_url", redactedURL(req.ServerURL),
			"status", resp.Status,
			"content_type", resp.ContentType,
			"size", len(resp.Body),
			"took", time.Since(begin),
		)
		writeJSON(w, http.StatusOK, resp)
	})
}

// operationURL is server_url with the operation and the message added to its
// query, as the client sends them.
func operationURL(req operationRequest, op string) (*url.URL, error) {
	u, err := parseServerURL(req.ServerURL)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("operation", op)
	if req.Message != "" {
		q.Set("message", req.Message)
	}
	u.RawQuery = q.Encode()
	return u, nil
}

func forwardOperation(ctx context.Context, target *url.URL) (operationResponse, error) {
	// built from the parsed URL, which http.NewRequest would parse again
	httpReq := (&http.Request{
		Method: http.MethodGet,
		URL:    target,
		Header: make(http.Header),
	}).WithContext(ctx)
	httpResp, err := operationClient.Do(httpReq)
	if err != nil {
		if neverConnected(err) {
			return operationResponse{}, &unreachableError{err: err}
		}
		return operationResponse{}, err
	}
	defer httpResp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(httpResp.Body, maxOperationResponseSize+1))
	if err != nil {
		return operationResponse{}, err
	}
	truncated := len(body) > maxOperationResponseSize
	if truncated {
		body = body[:maxOperationResponseSize]
	}

	return operationResponse{
		Status:      httpResp.StatusCode,
		ContentType: httpResp.Header.Get("Content-Type"),
		Location:    httpResp.Header.Get("Location"),
		Body:        body,
		Truncated:   truncated,
	}, nil
}

// neverConnected is a name that did not resolve or a connection that was
// not made: the request did not reach the server.
func neverConnected(err error) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "dial"
}

func (s *apiServer) failOperation(w http.ResponseWriter, op string, req operationRequest, begin time.Time, err error) {
	status, resp := errorStatus(err)
	level.Error(s.logger).Log(
		"msg", "forwarding failed",
		"op", op,
		"server_url", redactedURL(req.ServerURL),
		"status", status,
		"err", err,
		"took", time.Since(begin),
	)
	writeJSON(w, status, resp)
}

// parseServerURL accepts an absolute http(s) URL only.
func parseServerURL(rawURL string) (*url.URL, error) {
	if rawURL == "" {
		return nil, badRequest("server_url is required")
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, badRequest("server_url must be an absolute http(s) URL")
	}
	return u, nil
}
