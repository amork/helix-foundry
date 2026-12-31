package connector

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fhirRSAKey is a PKCS#8 RSA private key as PEM.
func fhirRSAKey(t *testing.T) (string, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), key
}

func fhirECKey(t *testing.T, curve elliptic.Curve) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

// fhirServer is a stand-in for an Epic-like server: SMART configuration, a
// token endpoint that checks the client assertion, a CapabilityStatement,
// searches that need a patient except for Patient, and a Group $export.
type fhirServer struct {
	t    *testing.T
	srv  *httptest.Server
	pub  *rsa.PublicKey
	mu   sync.Mutex
	log  []string
	auth []string // Authorization headers seen on FHIR calls

	// polls is how many 202s a status poll answers before it finishes.
	polls   int
	polled  int
	deleted bool
	// offHost is where one bulk file or next link points, when set.
	offHost string
	// patients are the Patient resources.
	patients []string
	// open serves every call without a credential; searchAll lets Condition
	// and Observation be searched without a patient.
	open, searchAll bool
}

func newFhirServer(t *testing.T, pub *rsa.PublicKey) *fhirServer {
	f := &fhirServer{t: t, pub: pub, polls: 2, patients: []string{"p1", "p2", "p3"}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fhirServer) base() string { return f.srv.URL + "/api/FHIR/R4" }

func (f *fhirServer) resource(typ, id string) string {
	switch typ {
	case "Patient":
		return fmt.Sprintf(`{"resourceType":"Patient","id":%q,"meta":{"lastUpdated":"2026-01-02T03:04:05Z"}}`, id)
	default:
		return fmt.Sprintf(`{"resourceType":%q,"id":%q,"subject":{"reference":"Patient/p1"}}`, typ, id)
	}
}

func (f *fhirServer) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.log = append(f.log, r.Method+" "+r.URL.RequestURI())
	f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/api/FHIR/R4")
	switch {
	case r.URL.Path == "/api/FHIR/R4/.well-known/smart-configuration":
		json.NewEncoder(w).Encode(map[string]string{"token_endpoint": f.srv.URL + "/oauth2/token"})
	case r.URL.Path == "/oauth2/token":
		f.token(w, r)
	case path == "/metadata":
		fmt.Fprint(w, `{"resourceType":"CapabilityStatement","fhirVersion":"4.0.1","rest":[{"mode":"server","resource":[{"type":"Patient"},{"type":"Observation"},{"type":"Condition"}]}]}`)
	default:
		f.fhir(w, r, path)
	}
}

func (f *fhirServer) token(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	bad := func(msg string) {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}
	if r.Form.Get("grant_type") != "client_credentials" ||
		r.Form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		bad("invalid_request")
		return
	}
	parts := strings.Split(r.Form.Get("client_assertion"), ".")
	if len(parts) != 3 {
		bad("invalid_client")
		return
	}
	var header map[string]string
	var claims struct {
		Iss, Sub, Aud, Jti string
		Exp                int64
	}
	hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
	cb, _ := base64.RawURLEncoding.DecodeString(parts[1])
	json.Unmarshal(hb, &header)
	json.Unmarshal(cb, &claims)
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if header["alg"] != "RS384" || header["kid"] != "key-1" ||
		claims.Iss != "my-app" || claims.Sub != "my-app" || claims.Aud != f.srv.URL+"/oauth2/token" ||
		claims.Jti == "" || claims.Exp < time.Now().Unix() {
		bad("invalid_client")
		return
	}
	if err := rsa.VerifyPKCS1v15(f.pub, crypto.SHA384, sha384Sum(parts[0]+"."+parts[1]), sig); err != nil {
		bad("invalid_client")
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"access_token": "tok-1", "token_type": "bearer", "expires_in": 300})
}

func (f *fhirServer) fhir(w http.ResponseWriter, r *http.Request, path string) {
	f.mu.Lock()
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	f.mu.Unlock()
	if !f.open && r.Header.Get("Authorization") != "Bearer tok-1" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch {
	case strings.HasSuffix(path, "/$export"):
		f.mu.Lock()
		f.polled = 0
		f.mu.Unlock()
		if r.Header.Get("Prefer") != "respond-async" || !strings.HasPrefix(path, "/Group/g1/") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Location", f.srv.URL+"/status/1?type="+url.QueryEscape(r.URL.Query().Get("_type")))
		w.WriteHeader(http.StatusAccepted)
	case strings.HasPrefix(r.URL.Path, "/status/1"):
		f.status(w, r)
	case strings.HasPrefix(r.URL.Path, "/files/"):
		w.Header().Set("Content-Type", "application/fhir+ndjson")
		for i, id := range f.patients {
			if i == 1 {
				fmt.Fprint(w, "\n") // blank lines are skipped
			}
			fmt.Fprintln(w, f.resource("Patient", id))
		}
		fmt.Fprintln(w, `{"resourceType":"OperationOutcome","id":"x"}`)
	case path == "/Patient":
		f.page(w, r, "Patient")
	case f.searchAll && (path == "/Condition" || path == "/Observation"):
		f.page(w, r, strings.TrimPrefix(path, "/"))
	case path == "/Condition", path == "/Observation":
		// Epic refuses searches that name no patient.
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"resourceType":"OperationOutcome","issue":[{"severity":"error","code":"required","diagnostics":"Missing patient parameter"}]}`)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fhirServer) status(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		f.mu.Lock()
		f.deleted = true
		f.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		return
	}
	f.mu.Lock()
	f.polled++
	pending := f.polled <= f.polls
	f.mu.Unlock()
	if pending {
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusAccepted)
		return
	}
	typ := r.URL.Query().Get("type")
	fileHost := f.srv.URL
	if f.offHost != "" {
		fileHost = f.offHost
	}
	json.NewEncoder(w).Encode(map[string]any{
		"requiresAccessToken": true,
		"output": []map[string]string{
			{"type": typ, "url": fileHost + "/files/1"},
			{"type": "Encounter", "url": fileHost + "/files/other"},
		},
	})
}

// page serves Patient in pages of two, linking the next through the server.
func (f *fhirServer) page(w http.ResponseWriter, r *http.Request, typ string) {
	offset := 0
	fmt.Sscan(r.URL.Query().Get("offset"), &offset)
	end := min(offset+2, len(f.patients))
	var entries []string
	for _, id := range f.patients[offset:end] {
		entries = append(entries, `{"resource":`+f.resource(typ, id)+`}`)
	}
	link := ""
	if end < len(f.patients) {
		next := f.srv.URL + "/api/FHIR/R4/Patient?_count=2&offset=" + fmt.Sprint(end)
		if f.offHost != "" {
			next = f.offHost + "/api/FHIR/R4/Patient?offset=" + fmt.Sprint(end)
		}
		link = fmt.Sprintf(`"link":[{"relation":"next","url":%q}],`, next)
	}
	fmt.Fprintf(w, `{"resourceType":"Bundle","type":"searchset",%s"entry":[%s]}`, link, strings.Join(entries, ","))
}

type fhirRows struct{ rows []map[string]any }

func (r *fhirRows) Write(row map[string]any) error { r.rows = append(r.rows, row); return nil }
func (r *fhirRows) WriteJSON(b []byte) error {
	var row map[string]any
	if err := json.Unmarshal(b, &row); err != nil {
		return err
	}
	return r.Write(row)
}

func fhirTestKind() *fhirKind {
	return &fhirKind{http: &http.Client{Timeout: 10 * time.Second, CheckRedirect: noRedirects}, allowHTTP: true}
}

func fhirSource(t *testing.T, k *fhirKind, f *fhirServer, secret string, mutate func(*FhirSettings)) Source {
	t.Helper()
	s := FhirSettings{BaseURL: f.base(), ClientID: "my-app", KeyID: "key-1", ResourceTypes: []string{"Patient", "Observation", "Encounter"}}
	if mutate != nil {
		mutate(&s)
	}
	raw, _ := json.Marshal(s)
	prepared, err := k.Prepare(Source{Settings: raw, Secret: secret})
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	return Source{Settings: prepared, Secret: secret}
}

func TestFhirPrepare(t *testing.T) {
	k := fhirTestKind()
	rsaPEM, _ := fhirRSAKey(t)
	prep := func(settings string, secret string) (FhirSettings, error) {
		raw, err := k.Prepare(Source{Settings: json.RawMessage(settings), Secret: secret})
		var s FhirSettings
		if err == nil {
			json.Unmarshal(raw, &s)
		}
		return s, err
	}
	s, err := prep(`{"base_url":"http://x.example/fhir/R4/","client_id":" app ","resource_types":["Patient","Observation","Patient"]}`, rsaPEM)
	if err != nil {
		t.Fatal(err)
	}
	if s.BaseURL != "http://x.example/fhir/R4" || s.Auth != "smart" || s.Algorithm != "RS384" || s.Scope != "system/*.read" ||
		s.ClientID != "app" || strings.Join(s.ResourceTypes, ",") != "Observation,Patient" {
		t.Errorf("prepared = %+v", s)
	}
	if s, err = prep(`{"base_url":"http://x.example","client_id":"app"}`, rsaPEM); err != nil || len(s.ResourceTypes) != len(fhirDefaultTypes) {
		t.Errorf("default types: %v %+v", err, s)
	}
	for name, c := range map[string]struct{ settings, secret, want string }{
		"no address":      {`{"client_id":"a"}`, rsaPEM, "FHIR address"},
		"plain http":      {`{"base_url":"http://x.example","client_id":"a"}`, rsaPEM, ""}, // allowed in tests only
		"no client":       {`{"base_url":"http://x.example"}`, rsaPEM, "client ID"},
		"not a key":       {`{"base_url":"http://x.example","client_id":"a"}`, "hunter2", "private key"},
		"wrong alg":       {`{"base_url":"http://x.example","client_id":"a","algorithm":"ES384"}`, rsaPEM, "does not fit ES384"},
		"unknown alg":     {`{"base_url":"http://x.example","client_id":"a","algorithm":"HS256"}`, rsaPEM, "RS384 or ES384"},
		"small curve":     {`{"base_url":"http://x.example","client_id":"a","algorithm":"ES384"}`, fhirECKey(t, elliptic.P256()), "P-384"},
		"bad type":        {`{"base_url":"http://x.example","client_id":"a","resource_types":["patient"]}`, rsaPEM, "not a FHIR resource type"},
		"bad group":       {`{"base_url":"http://x.example","client_id":"a","group_id":"a/b"}`, rsaPEM, "Group ID"},
		"unknown field":   {`{"base_url":"http://x.example","client_id":"a","nope":1}`, rsaPEM, "takes only"},
		"bearer w/ space": {`{"base_url":"http://x.example","auth":"bearer"}`, "a b", "single line"},
		"bearer w/ app":   {`{"base_url":"http://x.example","auth":"bearer","client_id":"a"}`, "token", "needs no"},
	} {
		_, err := prep(c.settings, c.secret)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
	if _, err := (&fhirKind{}).Prepare(Source{Settings: json.RawMessage(`{"base_url":"http://x.example","client_id":"a"}`), Secret: rsaPEM}); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Errorf("a real kind must refuse http: %v", err)
	}
	es := fhirECKey(t, elliptic.P384())
	if _, err := prep(`{"base_url":"https://x.example","client_id":"a","algorithm":"ES384"}`, es); err != nil {
		t.Errorf("ES384: %v", err)
	}
	if h := k.Hint(rsaPEM); !strings.HasPrefix(h, "private key ") || strings.Contains(h, "BEGIN") {
		t.Errorf("hint = %q", h)
	}
	if h := k.Hint("abcdefghijklmnop"); h != "…mnop" {
		t.Errorf("token hint = %q", h)
	}
}

func TestFhirAssertionES384(t *testing.T) {
	pemKey := fhirECKey(t, elliptic.P384())
	key, err := parseFhirKey(pemKey)
	if err != nil {
		t.Fatal(err)
	}
	jwt, err := fhirAssertion(FhirSettings{ClientID: "c", Algorithm: "ES384"}, key, "https://t", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(jwt, ".")
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	pub := key.Public().(*ecdsa.PublicKey)
	r, s := new(big.Int).SetBytes(sig[:48]), new(big.Int).SetBytes(sig[48:])
	if len(sig) != 96 || !ecdsa.Verify(pub, sha384Sum(parts[0]+"."+parts[1]), r, s) {
		t.Error("ES384 signature does not verify")
	}
}

func TestFhirDiscoverAndBulkExport(t *testing.T) {
	pemKey, key := fhirRSAKey(t)
	f := newFhirServer(t, &key.PublicKey)
	k := fhirTestKind()
	fhirPollMin, fhirPollCap = time.Millisecond, 5*time.Millisecond
	t.Cleanup(func() { fhirPollMin, fhirPollCap = time.Second, 30*time.Second })

	src := fhirSource(t, k, f, pemKey, func(s *FhirSettings) { s.GroupID = "g1" })
	d, err := k.Discover(context.Background(), src)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	var names []string
	for _, tb := range d.Tables {
		names = append(names, tb.Name)
		if len(tb.PrimaryKey) != 1 || tb.PrimaryKey[0] != "id" {
			t.Errorf("%s key = %v", tb.Name, tb.PrimaryKey)
		}
	}
	if strings.Join(names, ",") != "Observation,Patient" {
		t.Errorf("tables = %v", names)
	}
	if len(d.Unavailable) != 1 || d.Unavailable[0].Name != "Encounter" {
		t.Errorf("unavailable = %+v", d.Unavailable)
	}

	var w fhirRows
	if _, err := k.Sync(context.Background(), src, Table{Name: "Patient"}, &w); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if len(w.rows) != 3 {
		t.Fatalf("rows = %d, want 3 (blank line and OperationOutcome skipped)", len(w.rows))
	}
	if w.rows[0]["id"] != "p1" || w.rows[0]["patient_id"] != "p1" || w.rows[0]["last_updated"] != "2026-01-02T03:04:05Z" ||
		!strings.Contains(w.rows[0]["resource"].(string), `"resourceType":"Patient"`) {
		t.Errorf("row = %+v", w.rows[0])
	}
	if !f.deleted {
		t.Error("a finished export is not deleted")
	}
	if f.polled <= f.polls {
		t.Errorf("polled %d times, want more than %d", f.polled, f.polls)
	}
	// Another type's file in the export is never read.
	for _, l := range f.log {
		if strings.Contains(l, "/files/other") {
			t.Errorf("read a file of another type: %s", l)
		}
	}
	// The token was fetched once for the whole read.
	tokens := 0
	for _, l := range f.log {
		if strings.HasPrefix(l, "POST /oauth2/token") {
			tokens++
		}
	}
	if tokens != 1 {
		t.Errorf("token requests = %d, want 1", tokens)
	}
}

func TestFhirSearchPagesAndPatientRefusal(t *testing.T) {
	pemKey, key := fhirRSAKey(t)
	f := newFhirServer(t, &key.PublicKey)
	k := fhirTestKind()
	src := fhirSource(t, k, f, pemKey, nil)

	var w fhirRows
	if _, err := k.Sync(context.Background(), src, Table{Name: "Patient"}, &w); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if len(w.rows) != 3 {
		t.Errorf("rows = %d, want 3 across 2 pages", len(w.rows))
	}
	_, err := k.Sync(context.Background(), src, Table{Name: "Observation"}, &fhirRows{})
	if err == nil || !strings.Contains(err.Error(), "Missing patient parameter") || !strings.Contains(err.Error(), "Group ID") {
		t.Errorf("Observation search err = %v, want the server's words and the advice to set a Group ID", err)
	}
	// A test previews Patient and says why Observation can't be.
	d, err := k.Discover(context.Background(), src)
	if err != nil {
		t.Fatal(err)
	}
	for _, tb := range d.Tables {
		switch tb.Name {
		case "Patient":
			if len(tb.Preview) != 2 { // the first page of the preview's search holds two
				t.Errorf("Patient preview = %d", len(tb.Preview))
			}
		case "Observation":
			if !strings.Contains(tb.Problem, "Missing patient parameter") {
				t.Errorf("Observation problem = %q", tb.Problem)
			}
		}
	}
	if len(d.Warnings) == 0 {
		t.Error("no warning that tables are read by search")
	}
}

func TestFhirNeverSendsTheTokenElsewhere(t *testing.T) {
	pemKey, key := fhirRSAKey(t)
	f := newFhirServer(t, &key.PublicKey)
	var seen []string
	var mu sync.Mutex
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path+" auth="+r.Header.Get("Authorization"))
		mu.Unlock()
		fmt.Fprintln(w, f.resource("Patient", "far"))
	}))
	defer other.Close()
	f.offHost = other.URL
	k := fhirTestKind()
	fhirPollMin, fhirPollCap = time.Millisecond, 5*time.Millisecond
	t.Cleanup(func() { fhirPollMin, fhirPollCap = time.Second, 30*time.Second })

	// A Bundle's next link on another host is refused.
	err := func() error {
		_, err := k.Sync(context.Background(), fhirSource(t, k, f, pemKey, nil), Table{Name: "Patient"}, &fhirRows{})
		return err
	}()
	if err == nil || !strings.Contains(err.Error(), "another host") {
		t.Errorf("off-host next link err = %v", err)
	}
	// A bulk file on another host is read, without the credential.
	var w fhirRows
	if _, err := k.Sync(context.Background(), fhirSource(t, k, f, pemKey, func(s *FhirSettings) { s.GroupID = "g1" }), Table{Name: "Patient"}, &w); err != nil {
		t.Fatalf("bulk with an off-host file: %v", err)
	}
	if len(w.rows) != 1 || w.rows[0]["id"] != "far" {
		t.Errorf("rows = %+v", w.rows)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, s := range seen {
		if !strings.HasSuffix(s, "auth=") {
			t.Errorf("the credential reached another host: %s", s)
		}
	}
	if len(seen) == 0 {
		t.Error("the off-host file was never fetched")
	}
}

func TestFhirRejectedKeyAndExpiredToken(t *testing.T) {
	_, key := fhirRSAKey(t)
	f := newFhirServer(t, &key.PublicKey)
	k := fhirTestKind()
	// A key the server doesn't know is an AuthError in a refusal that says what to check.
	otherPEM, _ := fhirRSAKey(t)
	_, err := k.Discover(context.Background(), fhirSource(t, k, f, otherPEM, nil))
	var auth *AuthError
	if !errors.As(err, &auth) || !strings.Contains(err.Error(), "public key is registered") {
		t.Errorf("err = %v, want an AuthError", err)
	}
	// Discover's CapabilityStatement check fails first for a server that isn't FHIR.
	notFhir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `<html>`) }))
	defer notFhir.Close()
	raw, _ := json.Marshal(FhirSettings{BaseURL: notFhir.URL, Auth: "bearer"})
	src := Source{Settings: raw, Secret: "tokentokentoken"}
	if _, err := k.Discover(context.Background(), src); err == nil || !strings.Contains(err.Error(), "CapabilityStatement") {
		t.Errorf("err = %v", err)
	}
}

func TestFhirRowShapes(t *testing.T) {
	row, ok := fhirRow(json.RawMessage(`{"resourceType":"Observation","id":"o1","subject":{"reference":"Patient/p9"}}`))
	if !ok || row["patient_id"] != "p9" || row["last_updated"] != nil {
		t.Errorf("row = %+v", row)
	}
	row, _ = fhirRow(json.RawMessage(`{"resourceType":"Immunization","id":"i1","patient":{"reference":"Patient/p2"}}`))
	if row["patient_id"] != "p2" {
		t.Errorf("patient reference not read: %+v", row)
	}
	row, _ = fhirRow(json.RawMessage(`{"resourceType":"Organization","id":"org","subject":{"reference":"Group/g"}}`))
	if row["patient_id"] != nil {
		t.Errorf("a non-patient reference was taken: %+v", row)
	}
	if _, ok := fhirRow(json.RawMessage(`{"resourceType":"Patient"}`)); ok {
		t.Error("a resource with no id was kept")
	}
}

func TestFhirHistoryWindow(t *testing.T) {
	pemKey, key := fhirRSAKey(t)
	now := time.Date(2026, 12, 30, 15, 0, 0, 0, time.UTC)
	fhirNow = func() time.Time { return now }
	fhirPollMin, fhirPollCap = time.Millisecond, 5*time.Millisecond
	t.Cleanup(func() { fhirNow = time.Now; fhirPollMin, fhirPollCap = time.Second, 30*time.Second })
	k := fhirTestKind()
	prep := func(history string) FhirSettings {
		raw, _ := json.Marshal(FhirSettings{BaseURL: "http://x.example", ClientID: "a", HistoryStart: history})
		out, err := k.Prepare(Source{Settings: raw, Secret: pemKey})
		if err != nil {
			t.Fatalf("Prepare(%q): %v", history, err)
		}
		var s FhirSettings
		json.Unmarshal(out, &s)
		return s
	}
	if got := prep("").HistoryStart; got != "2024-12-30" {
		t.Errorf("default start = %q, want two years back", got)
	}
	if got := prep("ALL").HistoryStart; got != "all" {
		t.Errorf("all = %q", got)
	}
	if got := prep("2025-06-01").HistoryStart; got != "2025-06-01" {
		t.Errorf("start = %q", got)
	}
	for _, bad := range []string{"last year", "2027-01-01", "1980-01-01"} {
		raw, _ := json.Marshal(FhirSettings{BaseURL: "http://x.example", ClientID: "a", HistoryStart: bad})
		if _, err := k.Prepare(Source{Settings: raw, Secret: pemKey}); err == nil {
			t.Errorf("Prepare accepted history start %q", bad)
		}
	}

	f := newFhirServer(t, &key.PublicKey)
	f.searchAll = true
	src := fhirSource(t, k, f, pemKey, func(s *FhirSettings) { s.HistoryStart = "2025-06-01" })
	kickoffs := func() (all []string) {
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, l := range f.log {
			if strings.Contains(l, "/Group/g1/$export") || strings.Contains(l, "/Observation?") || strings.Contains(l, "/Patient?") {
				all = append(all, l)
			}
		}
		return
	}
	// Search: an event type carries the window, a reference type doesn't.
	for _, name := range []string{"Observation", "Patient"} {
		if _, err := k.Sync(context.Background(), src, Table{Name: name}, &fhirRows{}); err != nil {
			t.Fatalf("search %s: %v", name, err)
		}
	}
	var obs, pat string
	for _, l := range kickoffs() {
		switch {
		case strings.Contains(l, "/Observation?") && obs == "":
			obs = l
		case strings.Contains(l, "/Patient?") && pat == "":
			pat = l
		}
	}
	if !strings.Contains(obs, "_lastUpdated=ge2025-06-01T00%3A00%3A00Z") {
		t.Errorf("Observation search = %q, want the window", obs)
	}
	if strings.Contains(pat, "_lastUpdated") {
		t.Errorf("Patient search = %q, a reference type is read whole", pat)
	}
	// Bulk: _since on the event type's kick-off only.
	grp := fhirSource(t, k, f, pemKey, func(s *FhirSettings) { s.HistoryStart = "2025-06-01"; s.GroupID = "g1" })
	f.mu.Lock()
	f.log = nil
	f.mu.Unlock()
	for _, name := range []string{"Observation", "Patient"} {
		if _, err := k.Sync(context.Background(), grp, Table{Name: name}, &fhirRows{}); err != nil {
			t.Fatalf("bulk %s: %v", name, err)
		}
	}
	for _, l := range kickoffs() {
		switch {
		case strings.Contains(l, "_type=Observation") && !strings.Contains(l, "_since=2025-06-01T00%3A00%3A00Z"):
			t.Errorf("Observation export has no _since: %s", l)
		case strings.Contains(l, "_type=Patient") && strings.Contains(l, "_since"):
			t.Errorf("Patient export has a _since: %s", l)
		}
	}
	// "all" sends no window.
	all := fhirSource(t, k, f, pemKey, func(s *FhirSettings) { s.HistoryStart = "all" })
	f.mu.Lock()
	f.log = nil
	f.mu.Unlock()
	if _, err := k.Sync(context.Background(), all, Table{Name: "Observation"}, &fhirRows{}); err != nil {
		t.Fatal(err)
	}
	for _, l := range kickoffs() {
		if strings.Contains(l, "_lastUpdated") {
			t.Errorf("all still sent a window: %s", l)
		}
	}
}

func TestFhirOpenServer(t *testing.T) {
	_, key := fhirRSAKey(t)
	f := newFhirServer(t, &key.PublicKey)
	f.open = true
	k := fhirTestKind()
	prep := func(settings, secret string) error {
		_, err := k.Prepare(Source{Settings: json.RawMessage(settings), Secret: secret})
		return err
	}
	for name, c := range map[string]struct{ settings, secret string }{
		"a secret":    {`{"base_url":"http://x.example","auth":"none"}`, "token"},
		"a client id": {`{"base_url":"http://x.example","auth":"none","client_id":"a"}`, ""},
		"a scope":     {`{"base_url":"http://x.example","auth":"none","scope":"x"}`, ""},
	} {
		if err := prep(c.settings, c.secret); err == nil || !strings.Contains(err.Error(), "open server takes no credential") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if err := prep(`{"base_url":"http://x.example","auth":"none"}`, ""); err != nil {
		t.Fatal(err)
	}
	src := fhirSource(t, k, f, "", func(s *FhirSettings) {
		s.Auth, s.ClientID, s.KeyID = "none", "", ""
		s.ResourceTypes = []string{"Patient"}
	})
	d, err := k.Discover(context.Background(), src)
	if err != nil || len(d.Tables) != 1 || len(d.Tables[0].Preview) != 2 {
		t.Fatalf("Discover = %+v, %v", d, err)
	}
	var w fhirRows
	if _, err := k.Sync(context.Background(), src, Table{Name: "Patient"}, &w); err != nil || len(w.rows) != 3 {
		t.Fatalf("Sync = %d rows, %v", len(w.rows), err)
	}
	f.mu.Lock()
	for _, a := range f.auth {
		if a != "" {
			t.Errorf("an open server was sent %q", a)
		}
	}
	for _, l := range f.log {
		if strings.Contains(l, "/oauth2/token") || strings.Contains(l, "smart-configuration") {
			t.Errorf("an open server was asked to sign in: %s", l)
		}
	}
	f.mu.Unlock()
	if h := k.Hint(""); h != "no credential" {
		t.Errorf("hint = %q", h)
	}
	// A server that wants a credential is said so, not called a rejected key.
	f.open = false
	if _, err := k.Sync(context.Background(), src, Table{Name: "Patient"}, &fhirRows{}); err == nil || !strings.Contains(err.Error(), "open server") {
		t.Errorf("err = %v", err)
	}
}

// The example settings in examples/fhir are what a person copies: they must
// pass Prepare unchanged, and the Epic one must read the twelve defaults.
func TestFhirExampleSettings(t *testing.T) {
	k := &fhirKind{}
	pemKey, _ := fhirRSAKey(t)
	for file, secret := range map[string]string{"epic.settings.json": pemKey, "open-server.settings.json": ""} {
		raw, err := os.ReadFile("../../../examples/fhir/" + file)
		if err != nil {
			t.Fatal(err)
		}
		out, err := k.Prepare(Source{Settings: raw, Secret: secret})
		if err != nil {
			t.Errorf("%s: %v", file, err)
			continue
		}
		var s FhirSettings
		json.Unmarshal(out, &s)
		if file == "epic.settings.json" && strings.Join(s.ResourceTypes, ",") != strings.Join(sortedCopy(fhirDefaultTypes), ",") {
			t.Errorf("%s reads %v, want the defaults %v", file, s.ResourceTypes, fhirDefaultTypes)
		}
	}
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	slices.Sort(out)
	return out
}
