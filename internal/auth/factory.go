package auth

import (
	"fmt"
	"net/http"
	"time"

	"github.com/Askeban/veilgate-secure-gateway/internal/config"
)

// BuildChain constructs the configured inbound Authenticator chain in strict priority order:
//  1. Taintwall Mode B gw_tok.<jwt> (EdDSA/ES256)
//  2. SPIFFE / SPIRE (X.509-SVID mTLS SAN & JWT-SVID)
//  3. Enterprise OIDC / OAuth 2.1 Bearer JWT (JWKS / static keys)
//  4. Standard mTLS Client Cert CN
//  5. API Key (X-API-Key)
func BuildChain(cfg config.AuthConfig, roleLookup RoleLookup) (*Chain, error) {
	var chain []Authenticator
	httpClient := &http.Client{Timeout: 5 * time.Second}

	if cfg.TaintwallGwTok.Enabled {
		ks := NewKeyStore("", httpClient)
		for kid, raw := range cfg.TaintwallGwTok.Ed25519PublicKeys {
			if err := ks.AddStaticPEM(kid, raw); err != nil {
				return nil, fmt.Errorf("auth.taintwall_gwtok.ed25519_public_keys[%q]: %w", kid, err)
			}
		}
		for kid, raw := range cfg.TaintwallGwTok.ECDSAP256PublicKeys {
			if err := ks.AddStaticPEM(kid, raw); err != nil {
				return nil, fmt.Errorf("auth.taintwall_gwtok.ecdsa_p256_public_keys[%q]: %w", kid, err)
			}
		}
		chain = append(chain, NewGwTokAuthenticator(ks, cfg.TaintwallGwTok.Issuer, cfg.TaintwallGwTok.Audience))
	}

	if cfg.SPIFFE.Enabled {
		var ks *KeyStore
		if cfg.SPIFFE.JWKSURL != "" {
			ks = NewKeyStore(cfg.SPIFFE.JWKSURL, httpClient)
		}
		chain = append(chain, NewSPIFFEAuthenticator(
			cfg.SPIFFE.TrustDomains,
			cfg.SPIFFE.JWTSVIDAudience,
			ks,
			cfg.SPIFFE.RoleMappings,
		))
	}

	if cfg.JWT.Enabled {
		ks := NewKeyStore(cfg.JWT.JWKSURL, httpClient)
		for kid, raw := range cfg.JWT.StaticPubKeys {
			if err := ks.AddStaticPEM(kid, raw); err != nil {
				return nil, fmt.Errorf("auth.jwt.static_pub_keys[%q]: %w", kid, err)
			}
		}
		chain = append(chain, &JWTAuthenticator{
			Keys:       ks,
			Issuer:     cfg.JWT.Issuer,
			Audience:   cfg.JWT.Audience,
			RolesClaim: cfg.JWT.RolesClaim,
		})
	}

	chain = append(chain, &MTLSAuthenticator{})

	if cfg.APIKeys.Enabled || (!cfg.JWT.Enabled && !cfg.SPIFFE.Enabled && !cfg.TaintwallGwTok.Enabled) {
		chain = append(chain, &APIKeyAuthenticator{Lookup: roleLookup})
	}

	return NewChain(chain...), nil
}
