package connector

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// fhirKind reads a FHIR R4 server (Epic, Oracle Health, Azure Health Data
// Services, HAPI) through its REST API. A table is one resource type: its
// rows are the resources, each kept whole in `resource` beside a few
// columns every type shares (id, last_updated, patient_id).
//
// It signs in as SMART Backend Services (an OAuth2 client_credentials grant
// with a JWT client assertion signed by the customer's private key, RS384 or
// ES384, whose public key the customer registers with the vendor) or with a
// bearer token a person pastes.
//
// A table is read two ways. With a Group ID in the settings the read is
// FHIR Bulk Data: an asynchronous Group $export of the one resource type,
// polled to its end and streamed from its ndjson files. This is how Epic
// serves whole populations, since Epic refuses most searches that name no
// patient. Without one it is a search of the type, followed over the
// Bundle's next links, for servers that allow it.
//
// Every request goes through the guard (the base URL is the customer's), the
// credential is sent only to the base URL's host and the token endpoint, and
// a Bundle's next link or a bulk file on another host is never sent it.
type fhirKind struct {
	http *http.Client
	// allowHTTP lets tests use a loopback server; a customer's server is https.
	allowHTTP bool

	mu     sync.Mutex
	tokens map[string]fhirToken
}

var (
	_ Targeted      = (*fhirKind)(nil)
	_ IntervalFloor = (*fhirKind)(nil)
)

func (k *fhirKind) Name() string        { return "fhir" }
func (k *fhirKind) DisplayName() string { return "FHIR (Epic, Oracle Health…)" }

// FhirSettings are a FHIR connector's settings; the private key or bearer
// token is its secret.
type FhirSettings struct {
	// BaseURL is the server's FHIR root (Epic: …/api/FHIR/R4), https, with no
	// trailing slash.
	BaseURL string `json:"base_url"`
	// Auth is "smart" (SMART Backend Services, the default), "bearer" or
	// "none" (an open server, such as a public test server, which takes no
	// credential).
	Auth string `json:"auth,omitempty"`
	// TokenURL is the OAuth token endpoint; empty finds it in the server's
	// /.well-known/smart-configuration.
	TokenURL string `json:"token_url,omitempty"`
	// ClientID is the app's client ID (SMART only).
	ClientID string `json:"client_id,omitempty"`
	// KeyID is sent as the assertion's kid, the id of the registered key.
	KeyID string `json:"key_id,omitempty"`
	// Algorithm signs the assertion: RS384 (the default) or ES384.
	Algorithm string `json:"algorithm,omitempty"`
	// Scope is requested at the token endpoint; empty is system/*.read.
	Scope string `json:"scope,omitempty"`
	// GroupID reads tables by Bulk Data: the Group $export of this Group.
	GroupID string `json:"group_id,omitempty"`
	// ResourceTypes are the tables read, sorted and unique; empty is
	// fhirDefaultTypes.
	ResourceTypes []string `json:"resource_types,omitempty"`
	// HistoryStart is the first day of history read, YYYY-MM-DD, or "all".
	// It filters on when a resource was last updated (meta.lastUpdated), not
	// on its clinical date, and only for the event types: reference types
	// (fhirReferenceTypes) are always read whole, since events point at them.
	// Prepare stores two years before today when it is empty, so the window
	// never slides.
	HistoryStart string `json:"history_start,omitempty"`
}

const (
	fhirSmart  = "smart"
	fhirBearer = "bearer"
	fhirNone   = "none"
	// fhirAll is HistoryStart's word for no window.
	fhirAll = "all"
	// fhirMaxTypes bounds the tables one connector reads.
	fhirMaxTypes = 40
	// fhirScope is what a SMART connector asks for when none is chosen.
	fhirScope = "system/*.read"
	// fhirPageSize is the _count a search asks.
	fhirPageSize = 200
	// maxFhirPages bounds one search, which would not end if it grew as fast
	// as it is read.
	maxFhirPages = 100_000
	// fhirMinInterval is the least time between scheduled syncs: every sync
	// reads every table in full (and a bulk export is slow and heavy at the
	// server), so a connector syncs at most daily.
	fhirMinInterval = 24 * time.Hour
)

// fhirDefaultTypes are the tables a connector reads when none is chosen.
var fhirDefaultTypes = []string{
	"AllergyIntolerance", "Condition", "DiagnosticReport", "Encounter",
	"Immunization", "Location", "MedicationRequest", "Observation",
	"Organization", "Patient", "Practitioner", "Procedure",
}

// fhirReferenceTypes are read whole whatever the history window: clinical
// events refer to them, and a person's record is not "recent" by when it
// last changed.
var fhirReferenceTypes = map[string]bool{
	"Patient": true, "Practitioner": true, "PractitionerRole": true,
	"Organization": true, "Location": true, "Coverage": true,
}

// fhirNow is the clock the window starts from; tests pin it.
var fhirNow = time.Now

// Tests shorten these.
var (
	// fhirPollMax is how long a bulk export may run before the read fails.
	fhirPollMax = 4 * time.Hour
	// fhirPollMin and fhirPollCap bound the wait between polls of an export.
	fhirPollMin = time.Second
	fhirPollCap = 30 * time.Second
)

var (
	fhirTypeRE  = regexp.MustCompile(`^[A-Z][A-Za-z]{1,63}$`)
	fhirGroupRE = regexp.MustCompile(`^[A-Za-z0-9\-.]{1,64}$`)
)

func (k *fhirKind) MinInterval(Source) time.Duration { return fhirMinInterval }

// fhirSettingsOf decodes prepared settings.
func fhirSettingsOf(raw json.RawMessage) (FhirSettings, error) {
	var s FhirSettings
	if err := json.Unmarshal(orEmpty(raw), &s); err != nil || s.BaseURL == "" {
		return s, invalid("the FHIR settings are not valid; edit the connection and save it again")
	}
	return s, nil
}

// Prepare checks the settings and the shape of the credential without
// dialing.
func (k *fhirKind) Prepare(src Source) (json.RawMessage, error) {
	var s FhirSettings
	decoder := json.NewDecoder(bytes.NewReader(orEmpty(src.Settings)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&s); err != nil {
		return nil, invalid("this connector takes only its server's address, how it signs in, a Group ID and the resource types to read")
	}
	base, err := k.baseURL(s.BaseURL)
	if err != nil {
		return nil, err
	}
	s.BaseURL = base
	if s.Auth = strings.TrimSpace(s.Auth); s.Auth == "" {
		s.Auth = fhirSmart
	}
	secret := strings.TrimSpace(src.Secret)
	switch s.Auth {
	case fhirBearer:
		if s.TokenURL != "" || s.ClientID != "" || s.KeyID != "" || s.Algorithm != "" || s.Scope != "" {
			return nil, invalid("a bearer token needs no token endpoint, client ID, key, algorithm or scope")
		}
		if !src.SignIn && (secret == "" || strings.ContainsAny(secret, " \t\r\n")) {
			return nil, invalid("paste the bearer token, a single line with no spaces")
		}
	case fhirNone:
		if s.TokenURL != "" || s.ClientID != "" || s.KeyID != "" || s.Algorithm != "" || s.Scope != "" || secret != "" {
			return nil, invalid("an open server takes no credential, token endpoint, client ID, key, algorithm or scope")
		}
	case fhirSmart:
		if s.TokenURL = strings.TrimSpace(s.TokenURL); s.TokenURL != "" {
			if s.TokenURL, err = k.baseURL(s.TokenURL); err != nil {
				return nil, invalid("the token endpoint must be an https address")
			}
		}
		if s.ClientID = strings.TrimSpace(s.ClientID); s.ClientID == "" {
			return nil, invalid("enter the app's client ID")
		}
		s.KeyID = strings.TrimSpace(s.KeyID)
		if s.Algorithm = strings.ToUpper(strings.TrimSpace(s.Algorithm)); s.Algorithm == "" {
			s.Algorithm = "RS384"
		}
		if s.Algorithm != "RS384" && s.Algorithm != "ES384" {
			return nil, invalid("sign the assertion with RS384 or ES384")
		}
		if s.Scope = strings.TrimSpace(s.Scope); s.Scope == "" {
			s.Scope = fhirScope
		}
		if !src.SignIn {
			key, err := parseFhirKey(secret)
			if err != nil {
				return nil, invalid("paste the app's private key as PEM (PKCS#8, PKCS#1 or EC): %v", err)
			}
			if _, isRSA := key.(*rsa.PrivateKey); isRSA != (s.Algorithm == "RS384") {
				return nil, invalid("the private key does not fit %s: use an RSA key for RS384 and a P-384 EC key for ES384", s.Algorithm)
			}
			if ec, ok := key.(*ecdsa.PrivateKey); ok && ec.Curve != elliptic.P384() {
				return nil, invalid("an ES384 key must be on the P-384 curve")
			}
		}
	default:
		return nil, invalid("sign in with SMART Backend Services, a bearer token, or choose an open server")
	}
	if s.GroupID = strings.TrimSpace(s.GroupID); s.GroupID != "" && !fhirGroupRE.MatchString(s.GroupID) {
		return nil, invalid("a Group ID is letters, digits, - and . only")
	}
	today := fhirNow().UTC().Truncate(24 * time.Hour)
	switch hs := strings.TrimSpace(s.HistoryStart); {
	case hs == "":
		s.HistoryStart = today.AddDate(-2, 0, 0).Format(time.DateOnly)
	case strings.EqualFold(hs, fhirAll):
		s.HistoryStart = fhirAll
	default:
		start, err := time.Parse(time.DateOnly, hs)
		if err != nil {
			return nil, invalid("enter the first day of history as YYYY-MM-DD, or all")
		}
		if start.Year() < 1990 || start.After(today) {
			return nil, invalid("the first day of history must be between 1990-01-01 and today")
		}
		s.HistoryStart = start.Format(time.DateOnly)
	}
	types := make([]string, 0, len(s.ResourceTypes))
	for _, t := range s.ResourceTypes {
		if t = strings.TrimSpace(t); !fhirTypeRE.MatchString(t) {
			return nil, invalid("%q is not a FHIR resource type, which is a capitalised name such as Patient", t)
		}
		types = append(types, t)
	}
	slices.Sort(types)
	types = slices.Compact(types)
	if len(types) == 0 {
		types = slices.Clone(fhirDefaultTypes)
	}
	if len(types) > fhirMaxTypes {
		return nil, invalid("choose at most %d resource types", fhirMaxTypes)
	}
	s.ResourceTypes = types
	return json.Marshal(s)
}

// baseURL checks an address: https (http only in tests), a host, no query,
// fragment or credentials; the trailing slash is dropped.
func (k *fhirKind) baseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	switch {
	case err != nil || u.Host == "":
		return "", invalid("enter the server's FHIR address, such as https://fhir.example.org/api/FHIR/R4")
	case u.Scheme != "https" && !(k.allowHTTP && u.Scheme == "http"):
		return "", invalid("the server's address must start with https://")
	case u.User != nil || u.RawQuery != "" || u.Fragment != "":
		return "", invalid("the server's address takes no credentials, query or fragment")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String(), nil
}

// Target is where the credential goes: the server, the token endpoint and
// the app, so an edit can't send a stored key anywhere new.
func (k *fhirKind) Target(settings json.RawMessage) (string, error) {
	s, err := fhirSettingsOf(settings)
	return strings.Join([]string{s.BaseURL, s.Auth, s.TokenURL, s.ClientID}, " "), err
}

// Hint names a private key by the start of its fingerprint and a token by
// its last four characters; never more.
func (k *fhirKind) Hint(secret string) string {
	secret = strings.TrimSpace(secret)
	if strings.HasPrefix(secret, "-----BEGIN") {
		sum := sha256.Sum256([]byte(secret))
		return "private key " + hex.EncodeToString(sum[:])[:8]
	}
	if secret == "" {
		return "no credential"
	}
	if len(secret) < 12 {
		return "…"
	}
	return "…" + secret[len(secret)-4:]
}

// parseFhirKey reads a PEM private key: PKCS#8, PKCS#1 RSA or SEC1 EC.
func parseFhirKey(secret string) (crypto.Signer, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(secret)))
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if s, ok := key.(crypto.Signer); ok {
			switch key.(type) {
			case *rsa.PrivateKey, *ecdsa.PrivateKey:
				return s, nil
			}
		}
		return nil, errors.New("only RSA and EC keys are used")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, errors.New("not a private key it can read")
}

// fhirAssertion is the signed JWT a SMART Backend Services client presents
// at the token endpoint: iss and sub the client ID, aud the endpoint, a
// jti used once and five minutes to live.
func fhirAssertion(s FhirSettings, key crypto.Signer, tokenURL string, now time.Time) (string, error) {
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	header := map[string]string{"alg": s.Algorithm, "typ": "JWT"}
	if s.KeyID != "" {
		header["kid"] = s.KeyID
	}
	claims := map[string]any{
		"iss": s.ClientID, "sub": s.ClientID, "aud": tokenURL,
		"jti": hex.EncodeToString(jti), "exp": now.Add(5 * time.Minute).Unix(),
	}
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	b64 := base64.RawURLEncoding
	signing := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	sum := sha384Sum(signing)
	var sig []byte
	switch priv := key.(type) {
	case *rsa.PrivateKey:
		var err error
		if sig, err = rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA384, sum); err != nil {
			return "", err
		}
	case *ecdsa.PrivateKey:
		r, ss, err := ecdsa.Sign(rand.Reader, priv, sum)
		if err != nil {
			return "", err
		}
		sig = make([]byte, 96)
		r.FillBytes(sig[:48])
		new(big.Int).Set(ss).FillBytes(sig[48:])
	default:
		return "", errors.New("unsupported key")
	}
	return signing + "." + b64.EncodeToString(sig), nil
}

type fhirToken struct {
	value   string
	expires time.Time
}

// fhirClient sends one connector's requests.
type fhirClient struct {
	k        *fhirKind
	s        FhirSettings
	secret   string
	cacheKey string
}

func (k *fhirKind) client(src Source) (*fhirClient, error) {
	s, err := fhirSettingsOf(src.Settings)
	if err != nil {
		return nil, err
	}
	secret := strings.TrimSpace(src.Secret)
	sum := sha256.Sum256([]byte(s.BaseURL + "\x00" + s.ClientID + "\x00" + secret))
	return &fhirClient{k: k, s: s, secret: secret, cacheKey: hex.EncodeToString(sum[:])}, nil
}

// sameHost says whether u is on the FHIR server's own host, the only host
// the credential is sent to.
func (c *fhirClient) sameHost(u *url.URL) bool {
	base, err := url.Parse(c.s.BaseURL)
	return err == nil && u.Scheme == base.Scheme && u.Host == base.Host
}

// token is a bearer token for the server: the pasted one, or a SMART token
// kept until 30 seconds before it expires.
func (c *fhirClient) token(ctx context.Context) (string, error) {
	switch c.s.Auth {
	case fhirBearer:
		return c.secret, nil
	case fhirNone:
		return "", nil
	}
	c.k.mu.Lock()
	t, ok := c.k.tokens[c.cacheKey]
	c.k.mu.Unlock()
	if ok && time.Until(t.expires) > 30*time.Second {
		return t.value, nil
	}
	tokenURL, err := c.tokenURL(ctx)
	if err != nil {
		return "", err
	}
	key, err := parseFhirKey(c.secret)
	if err != nil {
		return "", invalid("the stored private key can't be read; edit the connection and paste it again")
	}
	assertion, err := fhirAssertion(c.s, key, tokenURL, time.Now())
	if err != nil {
		return "", refused(err, "FHIR: signing the client assertion failed")
	}
	form := url.Values{
		"grant_type":            {"client_credentials"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {assertion},
		"scope":                 {c.s.Scope},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", refused(err, "FHIR: the token endpoint is not a valid address")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.k.http.Do(req)
	if err != nil {
		return "", refused(err, "FHIR: the token endpoint did not answer")
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var oauthErr struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		_ = json.Unmarshal(body, &oauthErr)
		if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized {
			return "", rejectedCredential("FHIR", nil, "the server refused the app's sign-in (%s): check the client ID, that the public key is registered for it and that its key ID and algorithm match", fhirFirst(oauthErr.Error, resp.Status))
		}
		return "", refused(nil, "FHIR: the token endpoint answered %s", resp.Status)
	}
	var tr struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if json.Unmarshal(body, &tr) != nil || tr.AccessToken == "" {
		return "", refused(nil, "FHIR: the token endpoint sent no access token")
	}
	ttl := time.Duration(tr.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	c.k.mu.Lock()
	if c.k.tokens == nil {
		c.k.tokens = map[string]fhirToken{}
	}
	c.k.tokens[c.cacheKey] = fhirToken{tr.AccessToken, time.Now().Add(ttl)}
	c.k.mu.Unlock()
	return tr.AccessToken, nil
}

func fhirFirst(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// tokenURL is the settings' endpoint, else the one the server's
// .well-known/smart-configuration names.
func (c *fhirClient) tokenURL(ctx context.Context) (string, error) {
	if c.s.TokenURL != "" {
		return c.s.TokenURL, nil
	}
	body, status, _, err := c.fetch(ctx, c.s.BaseURL+"/.well-known/smart-configuration", false)
	if err != nil {
		return "", err
	}
	var conf struct {
		TokenEndpoint string `json:"token_endpoint"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &conf) != nil || conf.TokenEndpoint == "" {
		return "", invalid("the server doesn't say where to sign in (no /.well-known/smart-configuration): enter its token endpoint")
	}
	if _, err := c.k.baseURL(conf.TokenEndpoint); err != nil {
		return "", invalid("the server's token endpoint is not an https address")
	}
	return conf.TokenEndpoint, nil
}

// fetch is one GET without the credential unless auth is set. It returns the
// body (at most 64 MiB), the status and the headers.
func (c *fhirClient) fetch(ctx context.Context, rawURL string, auth bool, headers ...string) ([]byte, int, http.Header, error) {
	resp, err := c.do(ctx, http.MethodGet, rawURL, auth, headers...)
	if err != nil {
		return nil, 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, 0, nil, refused(err, "FHIR: reading the server's answer failed")
	}
	return body, resp.StatusCode, resp.Header, nil
}

// do sends one request. With auth it sends the bearer token, only to the
// server's own host. A rejected token is an AuthError.
func (c *fhirClient) do(ctx context.Context, method, rawURL string, auth bool, headers ...string) (*http.Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil, refused(err, "FHIR: the server sent an address that is not valid")
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return nil, refused(err, "FHIR: the server sent an address that is not valid")
	}
	req.Header.Set("Accept", "application/fhir+json")
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	if auth {
		if !c.sameHost(u) {
			return nil, refused(nil, "FHIR: the server pointed to %s, another host, which is never sent the credential", u.Host)
		}
		tok, err := c.token(ctx)
		if err != nil {
			return nil, err
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}
	var resp *http.Response
	for attempt := 0; ; attempt++ {
		if resp, err = c.k.http.Do(req); err != nil {
			return nil, refused(err, "FHIR: the server did not answer")
		}
		if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable) && attempt < 3 {
			wait := fhirRetryAfter(resp.Header.Get("Retry-After"), time.Duration(attempt+1)*time.Second)
			resp.Body.Close()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(wait):
			}
			continue
		}
		break
	}
	if auth && resp.StatusCode == http.StatusUnauthorized {
		resp.Body.Close()
		c.forget()
		if c.s.Auth == fhirNone {
			return nil, refused(nil, "FHIR: the server wants a credential; this connection is set to an open server")
		}
		return nil, rejectedCredential("FHIR", nil, "the server rejected the access token: check that the app is active and its scopes cover what is read")
	}
	return resp, nil
}

// forget drops a cached token the server rejected.
func (c *fhirClient) forget() {
	c.k.mu.Lock()
	delete(c.k.tokens, c.cacheKey)
	c.k.mu.Unlock()
}

// fhirRetryAfter reads a Retry-After in seconds, else def; at most 30 s.
func fhirRetryAfter(h string, def time.Duration) time.Duration {
	if n, err := strconv.Atoi(strings.TrimSpace(h)); err == nil && n >= 0 {
		def = time.Duration(n) * time.Second
	}
	return min(def, fhirPollCap)
}

// fhirOutcome words an OperationOutcome's first issue, for a failed request.
func fhirOutcome(body []byte) string {
	var o struct {
		Issue []struct {
			Diagnostics string `json:"diagnostics"`
			Details     struct {
				Text string `json:"text"`
			} `json:"details"`
		} `json:"issue"`
	}
	if json.Unmarshal(body, &o) == nil && len(o.Issue) > 0 {
		return strings.TrimSpace(fhirFirst(o.Issue[0].Details.Text, o.Issue[0].Diagnostics))
	}
	return ""
}

// Discover proves the credential and reads the server's CapabilityStatement:
// a type the server doesn't serve is unavailable. A test also previews five
// resources of each type, by search when there is no Group ID (a bulk export
// is too heavy to start for a test).
func (k *fhirKind) Discover(ctx context.Context, src Source) (Discovery, error) {
	c, err := k.client(src)
	if err != nil {
		return Discovery{}, err
	}
	body, status, _, err := c.fetch(ctx, c.s.BaseURL+"/metadata", false)
	if err != nil {
		return Discovery{}, err
	}
	if status != http.StatusOK {
		return Discovery{}, refused(nil, "FHIR: %s/metadata answered %d: check the server's address", c.s.BaseURL, status)
	}
	var cap struct {
		ResourceType string `json:"resourceType"`
		FhirVersion  string `json:"fhirVersion"`
		Rest         []struct {
			Mode     string `json:"mode"`
			Resource []struct {
				Type        string `json:"type"`
				Interaction []struct {
					Code string `json:"code"`
				} `json:"interaction"`
			} `json:"resource"`
		} `json:"rest"`
	}
	if json.Unmarshal(body, &cap) != nil || cap.ResourceType != "CapabilityStatement" {
		return Discovery{}, refused(nil, "FHIR: %s/metadata is not a FHIR CapabilityStatement: check the server's address", c.s.BaseURL)
	}
	if !strings.HasPrefix(cap.FhirVersion, "4.") {
		return Discovery{}, refused(nil, "FHIR: the server speaks FHIR %s; only R4 (4.0.1) is read", cap.FhirVersion)
	}
	served := map[string]bool{}
	for _, r := range cap.Rest {
		if r.Mode != "server" {
			continue
		}
		for _, res := range r.Resource {
			served[res.Type] = true
		}
	}
	// The credential is proved by a token; a bearer token by its first read, an
	// open server needs none.
	if _, err := c.token(ctx); err != nil {
		return Discovery{}, err
	}
	var d Discovery
	for _, t := range c.s.ResourceTypes {
		if !served[t] {
			d.Unavailable = append(d.Unavailable, Unavailable{Name: t, Reason: "the server's CapabilityStatement doesn't list it"})
			continue
		}
		table := Table{Name: t, PrimaryKey: []string{"id"}}
		if !src.ForSync && c.s.GroupID == "" {
			rows, problem, err := c.preview(ctx, t)
			if err != nil {
				return Discovery{}, err
			}
			table.Preview, table.Problem = rows, problem
		}
		d.Tables = append(d.Tables, table)
	}
	if len(d.Tables) == 0 {
		return Discovery{}, refused(nil, "FHIR: the server serves none of the chosen resource types")
	}
	if c.s.GroupID == "" && !src.ForSync {
		d.Warnings = append(d.Warnings, "no Group ID is set, so tables are read by search; Epic and some other servers refuse searches that name no patient, and a bulk export of a Group is how they serve whole populations")
	}
	return d, nil
}

// preview searches up to five resources of a type. A refusal is the table's
// problem, said in the server's words, not the connection's.
func (c *fhirClient) preview(ctx context.Context, t string) ([]json.RawMessage, string, error) {
	body, status, _, err := c.fetch(ctx, c.s.BaseURL+"/"+t+"?_count=5", true)
	if err != nil {
		return nil, "", err
	}
	if status != http.StatusOK {
		why := fhirOutcome(body)
		if why == "" {
			why = "the server answered " + strconv.Itoa(status)
		}
		return nil, why, nil
	}
	var b fhirBundle
	if json.Unmarshal(body, &b) != nil {
		return nil, "the server's answer is not a Bundle", nil
	}
	var rows []json.RawMessage
	for _, e := range b.Entry {
		if row, ok := fhirRow(e.Resource); ok {
			enc, _ := json.Marshal(row)
			rows = append(rows, enc)
		}
	}
	return rows, "", nil
}

type fhirBundle struct {
	ResourceType string `json:"resourceType"`
	Link         []struct {
		Relation string `json:"relation"`
		URL      string `json:"url"`
	} `json:"link"`
	Entry []struct {
		Resource json.RawMessage `json:"resource"`
	} `json:"entry"`
}

func (b fhirBundle) next() string {
	for _, l := range b.Link {
		if l.Relation == "next" {
			return l.URL
		}
	}
	return ""
}

// fhirRow is a resource as a row: id, when it last changed, the patient it
// is about, and the resource itself as JSON text. ok is false for a
// resource with no id and for an OperationOutcome a server mixes in.
func fhirRow(raw json.RawMessage) (map[string]any, bool) {
	var r struct {
		ResourceType string `json:"resourceType"`
		ID           string `json:"id"`
		Meta         struct {
			LastUpdated string `json:"lastUpdated"`
		} `json:"meta"`
		Subject struct {
			Reference string `json:"reference"`
		} `json:"subject"`
		Patient struct {
			Reference string `json:"reference"`
		} `json:"patient"`
	}
	if json.Unmarshal(raw, &r) != nil || r.ID == "" || r.ResourceType == "OperationOutcome" {
		return nil, false
	}
	ref := fhirFirst(r.Subject.Reference, r.Patient.Reference)
	patient := any(nil)
	switch {
	case r.ResourceType == "Patient":
		patient = r.ID
	case strings.HasPrefix(ref, "Patient/"):
		patient = strings.TrimPrefix(ref, "Patient/")
	}
	var updated any
	if r.Meta.LastUpdated != "" {
		updated = r.Meta.LastUpdated
	}
	return map[string]any{"id": r.ID, "last_updated": updated, "patient_id": patient, "resource": string(raw)}, true
}

// since is the window's start as a FHIR instant for type t, or "" when t is
// read whole (a reference type, or no window).
func (c *fhirClient) since(t string) string {
	if c.s.HistoryStart == "" || c.s.HistoryStart == fhirAll || fhirReferenceTypes[t] {
		return ""
	}
	return c.s.HistoryStart + "T00:00:00Z"
}

// Sync writes every resource of the table's type.
func (k *fhirKind) Sync(ctx context.Context, src Source, table Table, w RowWriter) (Table, error) {
	c, err := k.client(src)
	if err != nil {
		return table, err
	}
	if !slices.Contains(c.s.ResourceTypes, table.Name) {
		return table, invalid("the connector reads no resource type %q", table.Name)
	}
	if c.s.GroupID != "" {
		return table, c.bulk(ctx, table.Name, w)
	}
	return table, c.search(ctx, table.Name, w)
}

// search reads a type's pages, following next links on the server's host.
func (c *fhirClient) search(ctx context.Context, t string, w RowWriter) error {
	next := c.s.BaseURL + "/" + t + "?_count=" + strconv.Itoa(fhirPageSize)
	if since := c.since(t); since != "" {
		next += "&_lastUpdated=ge" + url.QueryEscape(since)
	}
	for page := 0; next != ""; page++ {
		if page >= maxFhirPages {
			return refused(nil, "FHIR: %s has more pages than a read follows", t)
		}
		body, status, _, err := c.fetch(ctx, next, true)
		if err != nil {
			return err
		}
		if status != http.StatusOK {
			msg := fhirOutcome(body)
			if msg == "" {
				msg = "status " + strconv.Itoa(status)
			}
			return refused(nil, "FHIR: searching %s failed (%s). If the server needs a patient for it, set a Group ID to read by bulk export", t, msg)
		}
		var b fhirBundle
		if err := json.Unmarshal(body, &b); err != nil {
			return refused(err, "FHIR: a page of %s is not a Bundle", t)
		}
		for _, e := range b.Entry {
			if row, ok := fhirRow(e.Resource); ok {
				if err := w.Write(row); err != nil {
					return err
				}
			}
		}
		if next = b.next(); next != "" {
			if next, err = c.sameHostURL(next); err != nil {
				return err
			}
		}
	}
	return nil
}

// sameHostURL resolves a link against the server and refuses one on another
// host, so a Bundle can't steer the credential elsewhere.
func (c *fhirClient) sameHostURL(raw string) (string, error) {
	base, _ := url.Parse(c.s.BaseURL)
	u, err := base.Parse(raw)
	if err != nil || !c.sameHost(u) {
		return "", refused(err, "FHIR: the server sent a page link on another host, which is not followed")
	}
	return u.String(), nil
}

// bulk reads a type by the Bulk Data Group $export: kick-off, poll the
// status URL, stream each ndjson file, delete the export.
func (c *fhirClient) bulk(ctx context.Context, t string, w RowWriter) error {
	kick := c.s.BaseURL + "/Group/" + url.PathEscape(c.s.GroupID) + "/$export?_type=" + url.QueryEscape(t) + "&_outputFormat=" + url.QueryEscape("application/fhir+ndjson")
	if since := c.since(t); since != "" {
		kick += "&_since=" + url.QueryEscape(since)
	}
	resp, err := c.do(ctx, http.MethodGet, kick, true, "Prefer", "respond-async")
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		msg := fhirOutcome(body)
		if msg == "" {
			msg = "status " + strconv.Itoa(resp.StatusCode)
		}
		return refused(nil, "FHIR: the server did not start the export of %s for Group %s (%s): check the Group ID and that the app may run bulk exports", t, c.s.GroupID, msg)
	}
	status, err := c.sameHostURL(resp.Header.Get("Content-Location"))
	if err != nil {
		return err
	}
	// The export is cancelled on every path that doesn't read it to its end,
	// with a context of its own, since ctx may be what ended.
	done := false
	defer func() {
		if done {
			return
		}
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		if r, err := c.do(cctx, http.MethodDelete, status, true); err == nil {
			r.Body.Close()
		}
	}()
	files, err := c.poll(ctx, status, t)
	if err != nil {
		return err
	}
	for _, f := range files {
		if err := c.stream(ctx, f, w); err != nil {
			return err
		}
	}
	done = true
	if r, err := c.do(ctx, http.MethodDelete, status, true); err == nil {
		r.Body.Close()
	}
	return nil
}

// fhirFile is one finished export file.
type fhirFile struct {
	URL  string
	Auth bool
}

// poll waits for the export to finish and returns the files of type t.
func (c *fhirClient) poll(ctx context.Context, status, t string) ([]fhirFile, error) {
	deadline := time.Now().Add(fhirPollMax)
	for {
		resp, err := c.do(ctx, http.MethodGet, status, true)
		if err != nil {
			return nil, err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusAccepted:
			if time.Now().After(deadline) {
				return nil, refused(nil, "FHIR: the export of %s didn't finish in %s", t, fhirPollMax)
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(max(fhirPollMin, fhirRetryAfter(resp.Header.Get("Retry-After"), fhirPollMin))):
			}
		case http.StatusOK:
			var out struct {
				RequiresAccessToken bool `json:"requiresAccessToken"`
				Output              []struct {
					Type string `json:"type"`
					URL  string `json:"url"`
				} `json:"output"`
				Error []struct {
					Type string `json:"type"`
					URL  string `json:"url"`
				} `json:"error"`
			}
			if err := json.Unmarshal(body, &out); err != nil {
				return nil, refused(err, "FHIR: the export's answer is not what Bulk Data says")
			}
			if len(out.Error) > 0 {
				return nil, refused(nil, "FHIR: the server reported errors in the export of %s", t)
			}
			var files []fhirFile
			for _, o := range out.Output {
				if o.Type == t {
					files = append(files, fhirFile{URL: o.URL, Auth: out.RequiresAccessToken})
				}
			}
			return files, nil
		default:
			msg := fhirOutcome(body)
			if msg == "" {
				msg = "status " + strconv.Itoa(resp.StatusCode)
			}
			return nil, refused(nil, "FHIR: the export of %s failed (%s)", t, msg)
		}
	}
}

// stream writes the rows of one ndjson file. The credential goes only to the
// server's own host, whatever the export says; a file elsewhere (a signed
// storage URL) is read without it.
func (c *fhirClient) stream(ctx context.Context, f fhirFile, w RowWriter) error {
	u, err := url.Parse(f.URL)
	if err != nil || u.Host == "" {
		return refused(err, "FHIR: the export named a file with an address that is not valid")
	}
	resp, err := c.do(ctx, http.MethodGet, f.URL, f.Auth && c.sameHost(u), "Accept", "application/fhir+ndjson")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return refused(nil, "FHIR: an export file answered status %d", resp.StatusCode)
	}
	return readNDJSON(resp.Body, func(line []byte) error {
		if row, ok := fhirRow(line); ok {
			return w.Write(row)
		}
		return nil
	})
}

// readNDJSON calls fn with each non-empty line, which may be any length.
func readNDJSON(r io.Reader, fn func(line []byte) error) error {
	var buf []byte
	chunk := make([]byte, 64<<10)
	for {
		n, err := r.Read(chunk)
		buf = append(buf, chunk[:n]...)
		for {
			i := bytes.IndexByte(buf, '\n')
			if i < 0 {
				break
			}
			if line := bytes.TrimSpace(buf[:i]); len(line) > 0 {
				if err := fn(line); err != nil {
					return err
				}
			}
			buf = buf[i+1:]
		}
		if err == io.EOF {
			if line := bytes.TrimSpace(buf); len(line) > 0 {
				return fn(line)
			}
			return nil
		}
		if err != nil {
			return refused(err, "FHIR: reading an export file failed")
		}
	}
}

// sha384Sum is the SHA-384 of s.
func sha384Sum(s string) []byte {
	sum := sha512.Sum384([]byte(s))
	return sum[:]
}
