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

// Binary update pins public source archives for nvproxy's supported drivers.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/google/go-github/v84/github"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
)

func fetch(ctx context.Context, client *http.Client, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "gvisor-nvidia-source-updater")
	return client.Do(req)
}

// publicTags returns the source commits for NVIDIA's published driver versions.
func publicTags(ctx context.Context, client *github.Client) (map[string]string, error) {
	commits := make(map[string]string)
	opts := &github.ListOptions{PerPage: 100}
	for {
		tags, resp, err := client.Repositories.ListTags(ctx, "NVIDIA", "open-gpu-kernel-modules", opts)
		if err != nil {
			return nil, err
		}
		for _, tag := range tags {
			name, commit := tag.GetName(), tag.GetCommit().GetSHA()
			if name == "" || commit == "" {
				return nil, fmt.Errorf("incomplete NVIDIA source tag: name %q, commit %q", name, commit)
			}
			commits[name] = commit
		}
		if resp.NextPage == 0 {
			return commits, nil
		}
		opts.Page = resp.NextPage
	}
}

func pinSource(ctx context.Context, client *http.Client, version, commit string) (sourcePin, error) {
	pin := sourcePin{version: version, commit: commit}
	if commit == "" {
		return pin, nil
	}
	archive, err := fetch(ctx, client, archiveURL(pin.commit))
	if err != nil {
		return pin, fmt.Errorf("download %s: %w", version, err)
	}
	defer archive.Body.Close()
	if archive.StatusCode != http.StatusOK {
		return pin, fmt.Errorf("download %s: HTTP %s", version, archive.Status)
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, archive.Body); err != nil {
		return pin, fmt.Errorf("hash %s: %w", version, err)
	}
	pin.sha256 = hex.EncodeToString(hash.Sum(nil))
	return pin, nil
}

func update(ctx context.Context, workspace string, candidates []string) error {
	nvproxy.Init()
	versions := nvproxy.SupportedDrivers()
	for _, s := range candidates {
		version, err := nvconf.DriverVersionFrom(s)
		if err != nil {
			return err
		}
		if !slices.Contains(versions, version) {
			versions = append(versions, version)
		}
	}
	client := &http.Client{Timeout: 5 * time.Minute}
	commits, err := publicTags(ctx, github.NewClient(client))
	if err != nil {
		return fmt.Errorf("list NVIDIA source tags: %w", err)
	}
	var pins []sourcePin
	for _, version := range versions {
		pin, err := pinSource(ctx, client, version.String(), commits[version.String()])
		if err != nil {
			return err
		}
		pins = append(pins, pin)
		if pin.commit == "" {
			fmt.Fprintf(os.Stderr, "%s: no public source version\n", version)
		} else {
			fmt.Fprintf(os.Stderr, "%s: %s\n", version, pin.commit)
		}
	}
	return writeMetadata(workspace, pins)
}

func main() {
	workspace := flag.String("workspace", os.Getenv("BUILD_WORKSPACE_DIRECTORY"), "repository root to update")
	flag.Parse()
	if *workspace == "" {
		flag.Usage()
		os.Exit(1)
	}
	if err := update(context.Background(), *workspace, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
