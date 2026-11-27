// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite

import (
	"context"

	"github.com/ory/x/errorsx"
)

// RequestedScopePolicy is the authorization server policy applied to the requested scope (RFC 6749 Section 3.3).
// It returns the requested scope the authorization server honors.
type RequestedScopePolicy func(ctx context.Context, client Client, requested Arguments, match ScopeStrategy) (Arguments, error)

// RejectUnregisteredScope fails with invalid_scope if any requested scope is not in the client registration.
func RejectUnregisteredScope(_ context.Context, client Client, requested Arguments, match ScopeStrategy) (Arguments, error) {
	for _, scope := range requested {
		if !match(client.GetScopes(), scope) {
			return nil, errorsx.WithStack(ErrInvalidScope.WithHintf("The OAuth 2.0 Client is not allowed to request scope '%s'.", scope))
		}
	}
	return requested, nil
}

// IgnoreUnregisteredScope ignores requested scopes that are not in the client registration. It fails with
// invalid_scope if the requested scope is ignored fully.
func IgnoreUnregisteredScope(_ context.Context, client Client, requested Arguments, match ScopeStrategy) (Arguments, error) {
	honored := Arguments{}
	for _, scope := range requested {
		if match(client.GetScopes(), scope) {
			honored = append(honored, scope)
		}
	}
	if len(requested) > 0 && len(honored) == 0 {
		return nil, errorsx.WithStack(ErrInvalidScope.WithHint("The OAuth 2.0 Client is not allowed to request any of the requested scopes."))
	}
	return honored, nil
}

// ApplyRequestedScopePolicy replaces the requested scope of the request with the scope honored by the policy.
func ApplyRequestedScopePolicy(ctx context.Context, c interface {
	ScopeStrategyProvider
	RequestedScopePolicyProvider
}, request Requester) error {
	honored, err := c.GetRequestedScopePolicy(ctx)(ctx, request.GetClient(), request.GetRequestedScopes(), c.GetScopeStrategy(ctx))
	if err != nil {
		return err
	}
	request.SetRequestedScopes(honored)
	return nil
}
