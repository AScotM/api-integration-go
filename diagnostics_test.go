package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEndpoint(t *testing.T) {
	c, e := newClient("https://example.org/api/v1/", time.Second, 0, "", "", "", nil)
	if e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{"https://example.org/admin", "../admin", "%2e%2e/admin", "//other.org/a", "https://other.org/api/v1/a", "a%2fb"} {
		if _, e := c.endpoint(p); e == nil {
			t.Errorf("accepted %s", p)
		}
	}
	if _, e := c.endpoint("/posts"); e != nil {
		t.Fatal(e)
	}
}
func TestPrecision(t *testing.T) {
	var v map[string]any
	if e := decode([]byte(`{"id":9007199254740993}`), &v); e != nil {
		t.Fatal(e)
	}
	if v["id"].(json.Number).String() != "9007199254740993" {
		t.Fatal(v)
	}
}
func TestRequest(t *testing.T) {
	n := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		if n == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"id":9007199254740993}`))
	}))
	defer s.Close()
	c, e := newClient(s.URL, time.Second, 1, "", "", "", nil)
	if e != nil {
		t.Fatal(e)
	}
	r := c.request(context.Background(), "GET", "/a?token=secret", nil, nil)
	if !r.Success || r.Attempts != 2 || strings.Contains(r.URL, "secret") || r.SHA256 == "" || len(r.Trace) == 0 {
		t.Fatalf("%+v", r)
	}
}
func TestInvalidJSON(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte("bad"))
	}))
	defer s.Close()
	c, _ := newClient(s.URL, time.Second, 0, "", "", "", nil)
	if c.request(context.Background(), "GET", "/", nil, nil).Success {
		t.Fatal("accepted invalid JSON")
	}
}
func TestRetryAfter(t *testing.T) {
	if d, ok := retryAfter("12"); !ok || d != 12*time.Second {
		t.Fatal(d, ok)
	}
	if _, ok := retryAfter(time.Now().Add(time.Minute).UTC().Format(http.TimeFormat)); !ok {
		t.Fatal("date rejected")
	}
}
