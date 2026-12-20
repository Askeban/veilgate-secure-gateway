package auth

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

// SPIREWorkloadClient wraps the CNCF go-spiffe/v2 Workload API for zero-touch
// in-memory X.509-SVID mTLS rotation and audience-scoped JWT-SVID fetching.
type SPIREWorkloadClient struct {
	x509Source *workloadapi.X509Source
	jwtSource  *workloadapi.JWTSource
}

// NewSPIREWorkloadClient connects to the local SPIRE Agent socket
// (e.g. "unix:///run/spire/sockets/agent.sock") and keeps SVIDs auto-rotated.
func NewSPIREWorkloadClient(ctx context.Context, socketPath string) (*SPIREWorkloadClient, error) {
	addr := strings.TrimSpace(socketPath)
	if addr == "" {
		return nil, fmt.Errorf("spiffe socket_path is empty")
	}
	opts := workloadapi.WithClientOptions(workloadapi.WithAddr(addr))

	x509Src, err := workloadapi.NewX509Source(ctx, opts)
	if err != nil {
		return nil, fmt.Errorf("connect SPIRE X509Source (%s): %w", addr, err)
	}
	jwtSrc, err := workloadapi.NewJWTSource(ctx, opts)
	if err != nil {
		_ = x509Src.Close()
		return nil, fmt.Errorf("connect SPIRE JWTSource (%s): %w", addr, err)
	}
	return &SPIREWorkloadClient{
		x509Source: x509Src,
		jwtSource:  jwtSrc,
	}, nil
}

// ServerMTLSConfig returns an auto-rotating server tls.Config verifying inbound client X.509-SVIDs.
func (c *SPIREWorkloadClient) ServerMTLSConfig(trustDomain string) (*tls.Config, error) {
	if strings.TrimSpace(trustDomain) == "" {
		return tlsconfig.MTLSServerConfig(c.x509Source, c.x509Source, tlsconfig.AuthorizeAny()), nil
	}
	td, err := spiffeid.TrustDomainFromString(trustDomain)
	if err != nil {
		return nil, fmt.Errorf("invalid SPIFFE trust domain %q: %w", trustDomain, err)
	}
	return tlsconfig.MTLSServerConfig(c.x509Source, c.x509Source, tlsconfig.AuthorizeMemberOf(td)), nil
}

// ClientMTLSConfig returns an auto-rotating client tls.Config for outbound upstream MCP mTLS.
func (c *SPIREWorkloadClient) ClientMTLSConfig(expectedSPIFFEID string) (*tls.Config, error) {
	if strings.TrimSpace(expectedSPIFFEID) == "" {
		return tlsconfig.MTLSClientConfig(c.x509Source, c.x509Source, tlsconfig.AuthorizeAny()), nil
	}
	id, err := spiffeid.FromString(expectedSPIFFEID)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream SPIFFE ID %q: %w", expectedSPIFFEID, err)
	}
	return tlsconfig.MTLSClientConfig(c.x509Source, c.x509Source, tlsconfig.AuthorizeID(id)), nil
}

// FetchJWTSVID fetches a short-lived, audience-scoped JWT-SVID from SPIRE.
func (c *SPIREWorkloadClient) FetchJWTSVID(ctx context.Context, audience string) (string, error) {
	svid, err := c.jwtSource.FetchJWTSVID(ctx, jwtsvid.Params{Audience: audience})
	if err != nil {
		return "", err
	}
	return svid.Marshal(), nil
}

// Close releases the underlying SPIRE Workload API streams.
func (c *SPIREWorkloadClient) Close() error {
	if c == nil {
		return nil
	}
	var firstErr error
	if c.x509Source != nil {
		if err := c.x509Source.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if c.jwtSource != nil {
		if err := c.jwtSource.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
