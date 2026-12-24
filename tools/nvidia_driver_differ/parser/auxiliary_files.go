// Copyright 2024 The gVisor Authors.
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

package parser

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
)

// LINT.IfChange

// sourceArchiveURL is the format of the URL of the source archive of a driver version.
const sourceArchiveURL = "https://github.com/NVIDIA/open-gpu-kernel-modules/archive/refs/tags/%s.tar.gz"

// LINT.ThenChange(../driver_sources.bzl)

// DownloadDriverSource downloads the headers of the given driver version into the given directory.
func DownloadDriverSource(
	ctx context.Context,
	dir string,
	version nvconf.DriverVersion,
) (_ *DriverSourceDir, err error) {
	source := &DriverSourceDir{
		ParentDirectory: dir,
		Version:         version,
	}
	sourcePath := filepath.Join(dir, source.Name())
	if err := os.Mkdir(sourcePath, 0755); err != nil {
		return nil, err
	}
	// The root rejects archive entries whose path leaves the directory.
	root, err := os.OpenRoot(sourcePath)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf(sourceArchiveURL, version), nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to download the source of driver %s: %w", version, err)
	}
	defer func() { err = errors.Join(err, resp.Body.Close()) }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to download the source of driver %s: HTTP %s", version, resp.Status)
	}
	gzipReader, err := gzip.NewReader(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to decompress the source of driver %s: %w", version, err)
	}
	for tarReader := tar.NewReader(gzipReader); ; {
		header, err := tarReader.Next()
		if err == io.EOF {
			// The tar archive can end before the gzip stream. Read the rest, which
			// has the checksum.
			if _, err := io.Copy(io.Discard, gzipReader); err != nil {
				return nil, fmt.Errorf("failed to decompress the source of driver %s: %w", version, err)
			}
			return source, nil
		}
		if err != nil {
			return nil, fmt.Errorf("failed to read the source of driver %s: %w", version, err)
		}
		// All entries are in one top-level directory.
		_, name, _ := strings.Cut(header.Name, "/")
		if header.Typeflag != tar.TypeReg || path.Ext(name) != ".h" {
			continue
		}
		if err := root.MkdirAll(path.Dir(name), 0755); err != nil {
			return nil, err
		}
		file, err := root.Create(name)
		if err != nil {
			return nil, err
		}
		_, err = io.Copy(file, tarReader)
		if err := errors.Join(err, file.Close()); err != nil {
			return nil, fmt.Errorf("failed to extract %s from the source of driver %s: %w", name, version, err)
		}
	}
}

// CreateIncludeFiles creates the necessary include files for the given driver version, and returns
// the config options for the files.
func CreateIncludeFiles(dir string, driverSource DriverSourceDir, nonUVMIoctls, uvmIoctls []nvproxy.IoctlName, uvmConstants []string) ([]ClangASTConfig, error) {
	// Create include file for non-uvm sources
	nonUVMFile, err := os.CreateTemp(dir, "include_non_uvm_*.cc")
	if err != nil {
		return nil, fmt.Errorf("failed to create temporary file: %w", err)
	}
	defer nonUVMFile.Close()

	includeSources, err := driverSource.GetNonUVMSourcePaths()
	if err != nil {
		return nil, fmt.Errorf("failed to get non-uvm include paths: %w", err)
	}
	if err := WriteIncludeFile(includeSources, nonUVMFile, nonUVMIoctls, nil /* constants */); err != nil {
		return nil, fmt.Errorf("failed to write include file: %w", err)
	}
	configNonUVM := NewParserConfig(
		dir,
		nonUVMFile.Name(),
		driverSource.GetNonUVMIncludePaths(),
	)

	// Create include file for uvm sources
	UVMFile, err := os.CreateTemp(dir, "include_uvm_*.cc")
	if err != nil {
		return nil, fmt.Errorf("failed to create temporary file: %w", err)
	}
	defer UVMFile.Close()

	includeSources = driverSource.GetUVMSourcePaths()
	if err := WriteIncludeFile(includeSources, UVMFile, uvmIoctls, uvmConstants); err != nil {
		return nil, fmt.Errorf("failed to write include file: %w", err)
	}
	configUVM := NewParserConfig(
		dir,
		UVMFile.Name(),
		driverSource.GetUVMIncludePaths(),
	)

	return []ClangASTConfig{configNonUVM, configUVM}, nil
}
