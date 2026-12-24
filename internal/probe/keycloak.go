// SPDX-License-Identifier: AGPL-3.0-or-later

package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// keycloakProbe reads /admin/serverinfo for the version.
//
// Unlike most other probes here, there is no anonymous path to the version
// at all: confirmed live against a quay.io/keycloak/keycloak container that
// /realms/<realm>/.well-known/openid-configuration (the one endpoint every
// realm always exposes without a token) carries no version field anywhere,
// and /admin/serverinfo — which does — answers 401 without one. A bearer
// access token, obtained the standard OpenID Connect way against the
// realms/master token endpoint, was confirmed live to work.
//
// Such tokens expire, so one kept in the config stops working. With kind:
// client-credentials the probe gets a fresh one on every run (D80).
type keycloakProbe struct{}

func (keycloakProbe) Meta() Meta {
	return Meta{
		Product:         "keycloak",
		Summary:         "Keycloak",
		DefaultScheme:   "https",
		Auth:            AuthSpec{Required: true, Kinds: []AuthKind{AuthClientCredentials, AuthBearer}},
		DefaultResolver: ResolverRef{Type: "endoflife", ID: "keycloak"},
	}
}

// keycloakServerInfo is the subset of /admin/serverinfo this probe needs.
// Verified against a live server's real JSON reply (see
// testdata/keycloak_26.7.3.json).
type keycloakServerInfo struct {
	SystemInfo struct {
		Version     string `json:"version"`
		JavaVersion string `json:"javaVersion"`
	} `json:"systemInfo"`
}

// keycloakToken exchanges the client id and secret for an access token in the
// credential's realm.
func keycloakToken(ctx context.Context, t Target) (string, error) {
	t.Path, t.Method = "", "" // overrides are meant for the version request
	realm := t.Creds.Realm
	if realm == "" {
		realm = "master"
	}
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {t.Creds.ClientID},
		"client_secret": {t.Creds.ClientSecret},
	}
	resp, err := FetchHTTP(ctx, t, Request{
		Path:    "/realms/" + realm + "/protocol/openid-connect/token",
		Method:  http.MethodPost,
		Accept:  "application/json",
		Body:    []byte(form.Encode()),
		Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
	})
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, err := ReadBody(resp)
	if err != nil {
		return "", err
	}
	var reply struct {
		AccessToken string `json:"access_token"`
	}
	// The body is never quoted in an error: it holds the token.
	if json.Unmarshal(body, &reply) != nil || reply.AccessToken == "" {
		return "", fmt.Errorf("%w: the token endpoint answered without an access_token", ErrUnparseable)
	}
	return reply.AccessToken, nil
}

func (keycloakProbe) Probe(ctx context.Context, t Target) (Observation, error) {
	start := time.Now()
	obs := Observation{
		Kind: "observation", ID: t.ID, Name: t.Name, Product: t.Product,
		CollectedAt: start.UTC(), TLSVerified: Verified(t.Address, t.TLS),
	}

	if t.Creds.Kind == AuthClientCredentials {
		token, err := keycloakToken(ctx, t)
		if err != nil {
			return obs, fmt.Errorf("getting an access token: %w", err)
		}
		t.Creds = Credentials{Kind: AuthBearer, Value: token}
	}

	resp, err := FetchHTTP(ctx, t, Request{
		Path:   "/admin/serverinfo",
		Accept: "application/json",
	})
	if err != nil {
		return obs, err
	}
	defer resp.Body.Close()
	obs.Endpoint = resp.Request.URL.Path
	obs.DurationMS = time.Since(start).Milliseconds()

	body, err := ReadBody(resp)
	if err != nil {
		return obs, err
	}

	var info keycloakServerInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return obs, fmt.Errorf("%w: /admin/serverinfo is not valid JSON: %w", ErrUnparseable, err)
	}
	if info.SystemInfo.Version == "" {
		// Keycloak leaves systemInfo out, with a 200, when the role is too weak.
		return obs, fmt.Errorf("%w: /admin/serverinfo carries no systemInfo.version; the account may lack the role for it (see README, \"Keycloak\")", ErrUnparseable)
	}

	obs.Version = info.SystemInfo.Version
	obs.Extra = map[string]string{}
	if info.SystemInfo.JavaVersion != "" {
		obs.Extra["javaVersion"] = info.SystemInfo.JavaVersion
	}
	return obs, nil
}
