// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/auth/credentials/downscope"
	"cloud.google.com/go/auth/credentials/impersonate"
	"cloud.google.com/go/compute/metadata"
)

const (
	// BucketTokenLifetime is the minimum lifetime of bucket tokens.
	BucketTokenLifetime = time.Hour

	// maxBucketTokenLifetime is the maximum lifetime of bucket tokens. It is
	// the maximum lifetime of Google Cloud service account access tokens.
	// Lifetimes over one hour require the organization policy constraint
	// constraints/iam.allowServiceAccountCredentialLifetimeExtension to list
	// the coordinator's service account.
	maxBucketTokenLifetime = 12 * time.Hour

	// bucketTokenLifetimeMargin is how much longer than requested bucket
	// tokens last, if they must last longer than BucketTokenLifetime. A job's
	// timer starts after its token is issued, and token expiry times are
	// rounded to seconds. Tokens that must last at most BucketTokenLifetime get
	// no margin: Google Cloud needs an organization policy for longer tokens.
	// Without enough margin, jobExpiry shortens the job.
	bucketTokenLifetimeMargin = time.Minute

	// maxJobTimeoutLimit is the longest job timeout for which a bucket token
	// can last the whole job.
	maxJobTimeoutLimit = maxBucketTokenLifetime - bucketTokenLifetimeMargin

	// tokenCheckAttempts and tokenCheckRetryInterval control the retries of
	// BucketTokenController.CheckLifetime.
	tokenCheckAttempts      = 3
	tokenCheckRetryInterval = 5 * time.Second

	// cloudPlatformScope is the OAuth scope that covers all Google Cloud APIs.
	cloudPlatformScope = "https://www.googleapis.com/auth/cloud-platform"
)

// BucketTokenController issues bucket tokens: access tokens that only grant certain
// roles on objects under a prefix in a Cloud Storage bucket.
//
// Tokens are cached by prefix.
//
// Safe for concurrent use.
type BucketTokenController struct {
	// The following fields are immutable.
	bucket               string
	availablePermissions []string
	serviceAccount       string
	creds                *auth.Credentials

	// mint issues a new token for prefix that lasts lifetime.
	mint func(ctx context.Context, prefix string, lifetime time.Duration) (*auth.Token, error)

	// mu protects tokens.
	mu sync.Mutex

	// +checklocks:mu
	tokens map[string]*auth.Token
}

// NewBucketTokenController returns a BucketTokenController that issues tokens for the given
// bucket granting the specified roles.
func NewBucketTokenController(ctx context.Context, bucket string, roles []string) (*BucketTokenController, error) {
	serviceAccount, err := metadata.EmailWithContext(ctx, "default")
	if err != nil {
		return nil, fmt.Errorf("failed to get service account from metadata server: %w", err)
	}
	creds, err := credentials.DetectDefault(&credentials.DetectOptions{
		Scopes: []string{cloudPlatformScope},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to detect default credentials: %w", err)
	}
	availablePermissions := make([]string, len(roles))
	for i, role := range roles {
		availablePermissions[i] = "inRole:" + role
	}
	b := &BucketTokenController{
		bucket:               bucket,
		availablePermissions: availablePermissions,
		serviceAccount:       serviceAccount,
		creds:                creds,
		tokens:               make(map[string]*auth.Token),
	}
	b.mint = b.generate
	return b, nil
}

// GetToken returns a token scoped to objects under prefix. The returned token will last at
// least bucketTokenRemaining(minLifetime), however if a longer-lasting cached token was
// found, it may last longer.
//
// minLifetime must be at most maxJobTimeoutLimit.
func (b *BucketTokenController) GetToken(ctx context.Context, prefix string, minLifetime time.Duration) (*auth.Token, error) {
	lifetime, err := bucketTokenLifetime(minLifetime)
	if err != nil {
		return nil, err
	}
	now := time.Now()

	b.mu.Lock()
	// Evict expired tokens to ensure we don't accumulate old builds' tokens
	for p, token := range b.tokens {
		if token.Expiry.Before(now) {
			delete(b.tokens, p)
		}
	}
	token, ok := b.tokens[prefix]
	b.mu.Unlock()

	if ok && !token.Expiry.Before(now.Add(bucketTokenRemaining(minLifetime))) {
		return token, nil
	}

	token, err = b.mint(ctx, prefix, lifetime)
	if err != nil {
		return nil, err
	}
	if err := checkBucketTokenExpiry(token.Expiry, now, minLifetime); err != nil {
		return nil, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokens[prefix] = token
	return token, nil
}

// CheckLifetime returns an error if b cannot issue a token that lasts
// minLifetime. It does nothing if minLifetime is at most BucketTokenLifetime,
// which Google Cloud always allows. It tries tokenCheckAttempts times.
func (b *BucketTokenController) CheckLifetime(
	ctx context.Context,
	minLifetime time.Duration,
) error {
	if minLifetime <= BucketTokenLifetime {
		return nil
	}
	var err error
	for attempt := 0; attempt < tokenCheckAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return errors.Join(err, ctx.Err())
			case <-time.After(tokenCheckRetryInterval):
			}
		}
		tokenCtx, cancel := context.WithTimeout(ctx, artifactTokenTimeout)
		_, err = b.GetToken(tokenCtx, tokenCheckPrefix, minLifetime)
		cancel()
		if err == nil {
			return nil
		}
	}
	return err
}

// bucketTokenRemaining returns how long a token that must last at least
// minLifetime must have left: minLifetime, plus bucketTokenLifetimeMargin if
// minLifetime is longer than BucketTokenLifetime.
func bucketTokenRemaining(minLifetime time.Duration) time.Duration {
	if minLifetime <= BucketTokenLifetime {
		return minLifetime
	}
	return minLifetime + bucketTokenLifetimeMargin
}

// bucketTokenLifetime returns the lifetime of a new token that must last at
// least minLifetime: bucketTokenRemaining(minLifetime), and at least
// BucketTokenLifetime.
func bucketTokenLifetime(minLifetime time.Duration) (time.Duration, error) {
	if minLifetime > maxJobTimeoutLimit {
		return 0, fmt.Errorf("token lifetime %v exceeds the maximum of %v", minLifetime, maxJobTimeoutLimit)
	}
	return max(bucketTokenRemaining(minLifetime), BucketTokenLifetime), nil
}

// checkBucketTokenExpiry returns an error if a token that was requested at now
// to last at least minLifetime expires at expiry, which is too early.
//
// Google Cloud does not issue service account tokens that last over one hour
// without the organization policy described at maxBucketTokenLifetime.
func checkBucketTokenExpiry(expiry, now time.Time, minLifetime time.Duration) error {
	if want := now.Add(minLifetime); expiry.Before(want) {
		return fmt.Errorf("token expires at %v, before %v", expiry, want)
	}
	return nil
}

// generate generates a new token for the objects whose names start with
// prefix, which lasts for lifetime.
func (b *BucketTokenController) generate(
	ctx context.Context,
	prefix string,
	lifetime time.Duration,
) (*auth.Token, error) {
	// Generate a fresh access token for the coordinator's service account
	// to downscope from.
	root, err := newImpersonatedCredentials(ctx, &impersonate.CredentialsOptions{
		TargetPrincipal: b.serviceAccount,
		Scopes:          []string{cloudPlatformScope},
		Lifetime:        lifetime,
		Credentials:     b.creds,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create impersonated credentials: %w", err)
	}

	creds, err := downscope.NewCredentials(&downscope.Options{
		Credentials: root,
		Rules: []downscope.AccessBoundaryRule{{
			AvailableResource:    "//storage.googleapis.com/projects/_/buckets/" + b.bucket,
			AvailablePermissions: b.availablePermissions,
			Condition: &downscope.AvailabilityCondition{
				Expression: fmt.Sprintf("resource.name.startsWith(%q)", "projects/_/buckets/"+b.bucket+"/objects/"+prefix),
			},
		}},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to configure downscoping: %w", err)
	}
	token, err := creds.Token(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to generate downscoped token: %w", err)
	}
	return token, nil
}

// artifactRoles are the roles that agents get on their build's artifacts.
var artifactRoles = []string{"roles/storage.objectCreator", "roles/storage.objectViewer"}

// tokenCheckPrefix is the prefix of the tokens that CheckLifetime gets. Build
// UUIDs cannot match it.
const tokenCheckPrefix = "coordinator-token-check/"

// artifactPrefix returns the prefix of the given build's artifacts in the
// artifact bucket.
//
// See BUILDKITE_ARTIFACT_UPLOAD_DESTINATION in startup.sh.
func artifactPrefix(build BuildUUID) string {
	return string(build) + "/"
}
