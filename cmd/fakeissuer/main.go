// Command fakeissuer is a DEMO-ONLY OIDC token issuer that imitates the shape
// of GitHub Actions OIDC tokens. It signs whatever claims you ask for, so it
// binds to loopback only and must never be exposed.
//
//	GET /.well-known/jwks                          public keys
//	GET /token?repository=o/r&ref=refs/heads/main&environment=production&aud=...
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/utkarshlubal/keybroker/internal/testissuer"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:9000", "listen address (loopback only)")
	flag.Parse()

	host, port, err := net.SplitHostPort(*addr)
	if err != nil {
		log.Fatal(err)
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		log.Fatalf("refusing to listen on non-loopback address %q", *addr)
	}
	iss, err := testissuer.New(fmt.Sprintf("http://%s:%s", host, port))
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("GET /.well-known/jwks", iss.JWKSHandler())
	mux.HandleFunc("GET /token", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		repo, ref := q.Get("repository"), q.Get("ref")
		if repo == "" || ref == "" {
			http.Error(w, "repository and ref are required", http.StatusBadRequest)
			return
		}
		aud := q.Get("aud")
		if aud == "" {
			aud = "keybroker"
		}
		tok, err := iss.Sign(iss.GitHubClaims(aud, repo, ref, q.Get("environment"), time.Now()))
		if err != nil {
			http.Error(w, "sign failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, tok)
	})
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("fakeissuer (DEMO ONLY) issuer=%s", iss.URL)
	log.Fatal(srv.ListenAndServe())
}
