// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRequestedScopePolicy(t *testing.T) {
	client := &DefaultClient{Scopes: Arguments{"foo", "bar"}}

	for k, c := range []struct {
		policy    RequestedScopePolicy
		requested Arguments
		expected  Arguments
		expectErr bool
	}{
		{policy: RejectUnregisteredScope, requested: Arguments{"foo", "bar"}, expected: Arguments{"foo", "bar"}},
		{policy: RejectUnregisteredScope, requested: Arguments{"foo", "baz"}, expectErr: true},
		{policy: IgnoreUnregisteredScope, requested: Arguments{"foo", "baz", "bar"}, expected: Arguments{"foo", "bar"}},
		{policy: IgnoreUnregisteredScope, requested: Arguments{"baz"}, expectErr: true},
		{policy: IgnoreUnregisteredScope, requested: Arguments{}, expected: Arguments{}},
	} {
		t.Run(fmt.Sprintf("case=%d", k), func(t *testing.T) {
			honored, err := c.policy(context.Background(), client, c.requested, ExactScopeStrategy)
			if c.expectErr {
				require.Error(t, err)
				assert.True(t, errors.Is(err, ErrInvalidScope))
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.expected, honored)
		})
	}
}

func TestApplyRequestedScopePolicy(t *testing.T) {
	newRequest := func() *Request {
		r := NewRequest()
		r.Client = &DefaultClient{Scopes: Arguments{"foo"}}
		r.SetRequestedScopes(Arguments{"foo", "baz"})
		return r
	}

	t.Run("case=rejects by default", func(t *testing.T) {
		err := ApplyRequestedScopePolicy(context.Background(), &Config{ScopeStrategy: ExactScopeStrategy}, newRequest())
		assert.True(t, errors.Is(err, ErrInvalidScope))
	})

	t.Run("case=ignores unregistered scope", func(t *testing.T) {
		r := newRequest()
		require.NoError(t, ApplyRequestedScopePolicy(context.Background(), &Config{ScopeStrategy: ExactScopeStrategy, RequestedScopePolicy: IgnoreUnregisteredScope}, r))
		assert.Equal(t, Arguments{"foo"}, r.GetRequestedScopes())
	})
}
