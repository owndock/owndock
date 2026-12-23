package data

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"time"

	"github.com/owndock/owndock/internal/modules/internalregistry/biz"
)

type TagClient struct {
	signer interface {
		Sign(biz.TokenAuthorization) (string, error)
	}
	client *http.Client
}

func NewTagClient(s interface {
	Sign(biz.TokenAuthorization) (string, error)
}, bundle []byte) (*TagClient, error) {
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}
	if len(bundle) > 0 && !roots.AppendCertsFromPEM(bundle) {
		return nil, biz.ErrTagUnavailable
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}, IdleConnTimeout: 30 * time.Second}
	return &TagClient{s, &http.Client{Transport: transport, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (c *TagClient) Remove(ctx context.Context, origin string, v biz.ImageCandidate, auth biz.TokenAuthorization) error {
	token, err := c.signer.Sign(auth)
	if err != nil {
		return err
	}
	// Never fall back to deleting a manifest by digest.
	endpoint := origin + "/v2/" + v.Repository + "/manifests/" + v.Tag
	for i, method := range []string{"HEAD", "DELETE", "HEAD"} {
		req, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json")
		if method == "DELETE" {
			req.Header.Set("If-Match", `"`+v.Digest+`"`)
		}
		resp, err := c.client.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if i == 0 && (resp.StatusCode != 200 || resp.Header.Get("Docker-Content-Digest") != v.Digest) || i == 1 && resp.StatusCode != 202 || i == 2 && resp.StatusCode != 404 {
			return biz.ErrTagUnavailable
		}
	}
	return nil
}
