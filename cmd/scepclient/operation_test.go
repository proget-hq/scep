package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// operationAnswer is an answer of /v1/cacert or /v1/cacaps, the success and
// the error fields together.
type operationAnswer struct {
	operationResponse
	Error       string `json:"error"`
	Unreachable bool   `json:"unreachable"`
}

func postOperation(t *testing.T, api *httptest.Server, path, token string, body interface{}) (int, operationAnswer) {
	t.Helper()
	var payload []byte
	if s, ok := body.(string); ok {
		payload = []byte(s)
	} else {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequest(http.MethodPost, api.URL+path, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}
	var out operationAnswer
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, out
}

// recordingServer answers every request with h and keeps the query of the
// last one.
func recordingServer(t *testing.T, h http.HandlerFunc) (*httptest.Server, *url.Values) {
	t.Helper()
	var query url.Values
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		query = r.URL.Query()
		h(w, r)
	}))
	t.Cleanup(ts.Close)
	return ts, &query
}

func TestAPIGetCACert(t *testing.T) {
	srv := newTestSCEPServer(t)
	api := newAPI(t, "", time.Minute)

	status, resp := postOperation(t, api, "/v1/cacert", "", operationRequest{ServerURL: srv.url})
	if status != http.StatusOK {
		t.Fatalf("status = %d, body %+v", status, resp)
	}
	if resp.Status != http.StatusOK || resp.ContentType != "application/x-x509-ca-cert" {
		t.Errorf("SCEP status = %d, content type %q", resp.Status, resp.ContentType)
	}
	if !bytes.Equal(resp.Body, srv.caCert.Raw) || resp.Truncated {
		t.Errorf("body is not the CA certificate (truncated: %v)", resp.Truncated)
	}
}

func TestAPIGetCACaps(t *testing.T) {
	srv := newTestSCEPServer(t)
	api := newAPI(t, "", time.Minute)

	status, resp := postOperation(t, api, "/v1/cacaps", "", operationRequest{ServerURL: srv.url})
	if status != http.StatusOK || resp.Status != http.StatusOK {
		t.Fatalf("status = %d, SCEP status %d, body %+v", status, resp.Status, resp)
	}
	if !strings.Contains(string(resp.Body), "POSTPKIOperation") {
		t.Errorf("body = %q, want the capabilities", resp.Body)
	}
}

func TestAPIOperationQuery(t *testing.T) {
	ts, query := recordingServer(t, func(w http.ResponseWriter, r *http.Request) {})
	api := newAPI(t, "", time.Minute)

	for _, tc := range []struct {
		path, serverURL, message string
		want                     url.Values
	}{
		{"/v1/cacert", ts.URL + "/scep", "ca&id=1", url.Values{"operation": {"GetCACert"}, "message": {"ca&id=1"}}},
		{"/v1/cacert", ts.URL + "/scep", "", url.Values{"operation": {"GetCACert"}}},
		{"/v1/cacaps", ts.URL + "/scep", "ca-id", url.Values{"operation": {"GetCACaps"}, "message": {"ca-id"}}},
		{"/v1/cacert", ts.URL + "/scep?profile=users", "ca-id", url.Values{"profile": {"users"}, "operation": {"GetCACert"}, "message": {"ca-id"}}},
	} {
		status, resp := postOperation(t, api, tc.path, "", operationRequest{ServerURL: tc.serverURL, Message: tc.message})
		if status != http.StatusOK {
			t.Fatalf("status = %d, body %+v", status, resp)
		}
		if query.Encode() != tc.want.Encode() {
			t.Errorf("%s %s %q: query = %q, want %q", tc.path, tc.serverURL, tc.message, query.Encode(), tc.want.Encode())
		}
	}
}

// Any answer of the SCEP server goes back as it came: the caller judges it.
func TestAPIOperationForwardsEveryAnswer(t *testing.T) {
	ts, _ := recordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/error":
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte("<html>restarting</html>"))
		case "/moved":
			http.Redirect(w, r, "https://scep.example/certsrv/mscep/", http.StatusMovedPermanently)
		case "/large":
			w.Header().Set("Content-Type", "application/x-x509-ca-cert")
			w.Write(bytes.Repeat([]byte{'x'}, maxOperationResponseSize+10))
		}
	})
	api := newAPI(t, "", time.Minute)

	status, resp := postOperation(t, api, "/v1/cacaps", "", operationRequest{ServerURL: ts.URL + "/error"})
	if status != http.StatusOK || resp.Status != http.StatusServiceUnavailable || resp.ContentType != "text/html" || string(resp.Body) != "<html>restarting</html>" {
		t.Errorf("server error: status = %d, answer %+v", status, resp)
	}

	status, resp = postOperation(t, api, "/v1/cacert", "", operationRequest{ServerURL: ts.URL + "/moved"})
	if status != http.StatusOK || resp.Status != http.StatusMovedPermanently || resp.Location != "https://scep.example/certsrv/mscep/" {
		t.Errorf("redirect: status = %d, answer %+v", status, resp)
	}

	status, resp = postOperation(t, api, "/v1/cacert", "", operationRequest{ServerURL: ts.URL + "/large"})
	if status != http.StatusOK || resp.Status != http.StatusOK || !resp.Truncated || len(resp.Body) != maxOperationResponseSize {
		t.Errorf("large: status = %d, SCEP status %d, truncated %v, %d bytes", status, resp.Status, resp.Truncated, len(resp.Body))
	}
}

func TestAPIOperationUnreachableServer(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	serverURL := ts.URL + "/scep"
	ts.Close()
	api := newAPI(t, "", time.Minute)

	urls := []string{serverURL}
	// a proxy of the environment would answer for a name that does not resolve
	if os.Getenv("HTTP_PROXY") == "" && os.Getenv("http_proxy") == "" {
		urls = append(urls, "http://scep.invalid/scep")
	}
	for _, u := range urls {
		status, resp := postOperation(t, api, "/v1/cacert", "", operationRequest{ServerURL: u})
		if status != http.StatusBadGateway || !resp.Unreachable || resp.Error == "" {
			t.Errorf("%s: status = %d, answer %+v, want 502 unreachable", u, status, resp)
		}
	}
}

func TestAPIOperationTimeout(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	ts, _ := recordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	})
	api := newAPI(t, "", 200*time.Millisecond)

	status, resp := postOperation(t, api, "/v1/cacaps", "", operationRequest{ServerURL: ts.URL})
	if status != http.StatusGatewayTimeout || resp.Unreachable {
		t.Fatalf("status = %d, answer %+v, want 504", status, resp)
	}
	if !strings.Contains(resp.Error, "GetCACaps did not finish within 200ms") {
		t.Errorf("error = %q", resp.Error)
	}
}

func TestAPIOperationBadRequest(t *testing.T) {
	api := newAPI(t, "", time.Minute)
	for name, tc := range map[string]struct {
		body interface{}
		want string
	}{
		"not JSON":      {"{", "invalid JSON body"},
		"unknown field": {`{"server_url":"http://x/scep","operation":"PKIOperation"}`, "unknown field"},
		"no server_url": {operationRequest{}, "server_url is required"},
		"relative url":  {operationRequest{ServerURL: "scep.example/scep"}, "absolute http(s) URL"},
		"ftp url":       {operationRequest{ServerURL: "ftp://scep.example/scep"}, "absolute http(s) URL"},
	} {
		t.Run(name, func(t *testing.T) {
			status, resp := postOperation(t, api, "/v1/cacert", "", tc.body)
			if status != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400, body %+v", status, resp)
			}
			if !strings.Contains(resp.Error, tc.want) {
				t.Errorf("error = %q, want it to contain %q", resp.Error, tc.want)
			}
		})
	}
}

func TestAPIOperationTokenAndMethod(t *testing.T) {
	srv := newTestSCEPServer(t)
	api := newAPI(t, "t0ken", time.Minute)

	for _, path := range []string{"/v1/cacert", "/v1/cacaps"} {
		for _, token := range []string{"", "wrong"} {
			if status, _ := postOperation(t, api, path, token, operationRequest{ServerURL: srv.url}); status != http.StatusUnauthorized {
				t.Errorf("%s token %q: status = %d, want 401", path, token, status)
			}
		}
		if status, resp := postOperation(t, api, path, "t0ken", operationRequest{ServerURL: srv.url}); status != http.StatusOK {
			t.Errorf("%s: status = %d, answer %+v", path, status, resp)
		}

		req, _ := http.NewRequest(http.MethodGet, api.URL+path, nil)
		req.Header.Set("Authorization", "Bearer t0ken")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("GET %s: status = %d, want 405", path, resp.StatusCode)
		}
	}
}
