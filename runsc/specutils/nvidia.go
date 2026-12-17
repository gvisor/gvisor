// Copyright 2023 The gVisor Authors.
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

package specutils

import (
	"bytes"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/runsc/config"
)

const (
	// NVIDIA_VISIBLE_DEVICES environment variable controls which GPUs are
	// visible and accessible to the container.
	nvidiaVisibleDevsEnv = "NVIDIA_VISIBLE_DEVICES"
	// NVIDIA_DRIVER_CAPABILITIES environment variable allows to fine-tune which
	// NVIDIA driver components are mounted and accessible within a container.
	nvidiaDriverCapsEnv = "NVIDIA_DRIVER_CAPABILITIES"
	// NVIDIA_MIG_MONITOR_DEVICES environment variable asks the NVIDIA runtime
	// hook for the mig/monitor capability of the driver.
	nvidiaMIGMonitorDevsEnv = "NVIDIA_MIG_MONITOR_DEVICES"
	// CUDA_VERSION environment variable indicates the version of the CUDA
	// toolkit installed on in the container image.
	cudaVersionEnv = "CUDA_VERSION"
	// NVIDIA_REQUIRE_CUDA environment variable indicates the CUDA toolkit
	// version that a container needs.
	requireCudaEnv = "NVIDIA_REQUIRE_CUDA"
	// AnnotationNVProxy enables nvproxy.
	AnnotationNVProxy = "dev.gvisor.internal.nvproxy"
)

// nvidiaMIGIndexRegex matches a MIG device that NVIDIA_VISIBLE_DEVICES names
// by index, as <GPU index>:<MIG index>.
var nvidiaMIGIndexRegex = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^[[:digit:]]+:[[:digit:]]+$`)
})

// isNvidiaMIGDevice returns true if device, an entry of
// NVIDIA_VISIBLE_DEVICES, names a MIG device.
func isNvidiaMIGDevice(device string) bool {
	return strings.HasPrefix(device, "MIG-") || nvidiaMIGIndexRegex().MatchString(device)
}

// nvidiaMIGUUIDRegex matches a MIG device that NVIDIA_VISIBLE_DEVICES names
// by UUID.
var nvidiaMIGUUIDRegex = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^MIG-(?:[[:xdigit:]]{8}(?:-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}|GPU-[[:xdigit:]]{8}(?:-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}/[[:digit:]]+/[[:digit:]]+)$`)
})

// NVProxyEnabled returns true if nvproxy should be enabled.
func NVProxyEnabled(spec *specs.Spec, conf *config.Config) bool {
	return conf.NVProxy || AnnotationToBool(spec, AnnotationNVProxy) || GPUFunctionalityRequested(spec, conf)
}

// GPUFunctionalityRequested returns true if the container should have access
// to GPU functionality based on the spec.
func GPUFunctionalityRequested(spec *specs.Spec, conf *config.Config) bool {
	// In GKE, the nvidia_gpu device plugin injects NVIDIA devices into
	// spec.Linux.Devices when GPUs are allocated to a container.
	if spec.Linux != nil {
		for _, dev := range spec.Linux.Devices {
			if dev.Path == "/dev/nvidiactl" {
				return true
			}
		}
	}
	return GPUFunctionalityRequestedViaHook(spec, conf)
}

// GPUFunctionalityRequestedViaHook returns true if the container should have
// access to GPU functionality configured via nvidia-container-runtime-hook.
// This hook is used by:
// - Docker when using `--gpus` flag from the CLI.
// - nvidia-container-runtime when using its legacy mode.
func GPUFunctionalityRequestedViaHook(spec *specs.Spec, conf *config.Config) bool {
	kind := findNvidiaHook(spec, conf)
	if kind == nvidiaHookNone {
		return false
	}
	// In Docker mode, GPU access is only requested if NVIDIA_VISIBLE_DEVICES is
	// non-empty and set to a value that doesn't mean "no GPU".
	if spec.Process == nil {
		return false
	}
	nvd := nvidiaVisibleDevsEnvVar(spec.Process.Env, kind)
	// A value of "none" means "no GPU device, but still access to driver
	// functionality", so it is not a value we check for here.
	return nvd != "" && nvd != "void"
}

// nvcapDeviceRegex matches the path of an nvcap device and captures its
// minor number.
var nvcapDeviceRegex = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^/dev/nvidia-caps/nvidia-cap([[:digit:]]+)$`)
})

// NVCapDeviceMinor returns the device minor number in the path of an nvcap
// device. It returns false if devicePath is not the path of an nvcap device.
func NVCapDeviceMinor(devicePath string) (uint32, bool) {
	match := nvcapDeviceRegex().FindStringSubmatch(devicePath)
	if match == nil {
		return 0, false
	}
	minor, err := strconv.ParseUint(match[1], 10, 32)
	if err != nil || strconv.FormatUint(minor, 10) != match[1] {
		return 0, false
	}
	return uint32(minor), true
}

// nvidiaHostSettings reads the host settings. Tests replace it.
var nvidiaHostSettings = nvconf.GetHostSettings

// NVCapHostSettingsOptions returns the options of the host settings of a
// container that may have nvcaps, with the given allowed driver capabilities.
// If SelectMIGDevices is true in them, NVIDIA_VISIBLE_DEVICES names the MIG
// devices that the legacy NVIDIA runtime hook selects, and MIGDeviceList must
// be set to the result of NvidiaHookMIGDeviceList.
func NVCapHostSettingsOptions(spec *specs.Spec, conf *config.Config, driverCaps nvconf.DriverCaps) nvconf.HostSettingsOptions {
	migDevicesNamed := NvidiaMIGDevicesRequestedViaHook(spec, conf)
	return nvconf.HostSettingsOptions{
		DriverCaps:       driverCaps,
		WantMIGNVCaps:    migDevicesNamed || NVCapDevicesRequested(spec) || NvidiaAllDevicesRequestedViaHook(spec, conf),
		SelectMIGDevices: migDevicesNamed,
	}
}

// NVCapDeviceMinorsAllowed returns the minor numbers of the nvcap devices
// that the host may expose to the sandbox of the container: those of the
// nvcaps that a container of the sandbox may have. The device of any other
// nvcap in the spec stays out of reach of the sandbox.
func NVCapDeviceMinorsAllowed(spec *specs.Spec, conf *config.Config) map[uint32]struct{} {
	if !NVProxyEnabled(spec, conf) || !NVCapDevicesRequested(spec) {
		return nil
	}
	driverCaps, err := NVProxyDriverCapsAllowed(conf)
	if err != nil {
		// No nvcap that needs a driver capability is allowed.
		driverCaps = 0
	}
	opts := NVCapHostSettingsOptions(spec, conf, driverCaps)
	if opts.SelectMIGDevices {
		// The NVIDIA runtime hook mounts the devices of its MIG devices.
		opts.WantMIGNVCaps = false
		opts.SelectMIGDevices = false
	}
	settings, err := nvidiaHostSettings(opts)
	if err != nil {
		log.Warningf("Exposing no nvcap device: %v", err)
		return nil
	}
	minors := make(map[uint32]struct{})
	for _, c := range settings.NVCaps {
		minors[c.Minor] = struct{}{}
	}
	return minors
}

// NVCapDeviceAllowed returns true if path is the path of an nvcap device
// whose minor number is in minors.
func NVCapDeviceAllowed(path string, minors map[uint32]struct{}) bool {
	minor, ok := NVCapDeviceMinor(path)
	if !ok {
		return false
	}
	_, ok = minors[minor]
	return ok
}

// NVCapDevicesRequested returns true if the spec lists an nvcap device.
func NVCapDevicesRequested(spec *specs.Spec) bool {
	if spec.Linux == nil {
		return false
	}
	for _, device := range spec.Linux.Devices {
		if _, ok := NVCapDeviceMinor(device.Path); ok {
			return true
		}
	}
	return false
}

// AllDevicesAllowed returns true if the device cgroup rules of the spec allow
// every device, as those of a privileged container do. The spec of such a
// container lists every device of the host. A later rule overrides an earlier
// one, so no rule that denies a device may follow the rule that allows all.
func AllDevicesAllowed(spec *specs.Spec) bool {
	if spec.Linux == nil || spec.Linux.Resources == nil {
		return false
	}
	// A major or minor number that is not set, or is -1, means all of them.
	all := func(n *int64) bool { return n == nil || *n == -1 }
	allAccess := func(access string) bool {
		return strings.Contains(access, "r") && strings.Contains(access, "w") && strings.Contains(access, "m")
	}
	allowed := false
	for _, rule := range spec.Linux.Resources.Devices {
		if !rule.Allow {
			allowed = false
		} else if (rule.Type == "" || rule.Type == "a") && all(rule.Major) && all(rule.Minor) && allAccess(rule.Access) {
			allowed = true
		}
	}
	return allowed
}

// NvidiaAllDevicesRequestedViaHook returns true if the legacy NVIDIA runtime
// hook selects every device of the host, which includes its MIG devices,
// because NVIDIA_VISIBLE_DEVICES is "all".
func NvidiaAllDevicesRequestedViaHook(spec *specs.Spec, conf *config.Config) bool {
	if spec.Process == nil || findNvidiaHook(spec, conf) != nvidiaHookLegacy {
		return false
	}
	return nvidiaVisibleDevsEnvVar(spec.Process.Env, nvidiaHookLegacy) == "all"
}

// NvidiaMIGDevicesRequestedViaHook returns true if the legacy NVIDIA runtime
// hook selects a MIG device that NVIDIA_VISIBLE_DEVICES names.
func NvidiaMIGDevicesRequestedViaHook(spec *specs.Spec, conf *config.Config) bool {
	if spec.Process == nil || !GPUFunctionalityRequestedViaHook(spec, conf) || findNvidiaHook(spec, conf) != nvidiaHookLegacy {
		return false
	}
	for _, device := range strings.Split(nvidiaVisibleDevsEnvVar(spec.Process.Env, nvidiaHookLegacy), ",") {
		if isNvidiaMIGDevice(device) {
			return true
		}
	}
	return false
}

// NvidiaHookMIGDeviceList returns what `nvidia-container-cli list` prints for
// the devices that the NVIDIA runtime hook selects through
// NVIDIA_VISIBLE_DEVICES.
//
// Precondition: NvidiaMIGDevicesRequestedViaHook(spec, conf).
func NvidiaHookMIGDeviceList(spec *specs.Spec, conf *config.Config) ([]byte, error) {
	devices, err := ParseNvidiaVisibleDevices(spec, conf)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("nvidia-container-cli", "list", "--device="+devices)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	list, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("nvidia-container-cli list --device=%s: %w\nstderr: %s", devices, err, stderr.String())
	}
	return list, nil
}

type nvidiaHookKind uint8

const (
	nvidiaHookNone nvidiaHookKind = iota
	nvidiaHookLegacy
	nvidiaHookCDI
)

func findNvidiaHook(spec *specs.Spec, conf *config.Config) nvidiaHookKind {
	if spec.Hooks != nil {
		for _, h := range spec.Hooks.CreateContainer {
			if strings.HasSuffix(h.Path, "/nvidia-cdi-hook") {
				return nvidiaHookCDI
			}
		}
		for _, h := range spec.Hooks.Prestart {
			if strings.HasSuffix(h.Path, "/nvidia-container-runtime-hook") {
				return nvidiaHookLegacy
			}
		}
	}
	if conf.NVProxyDocker {
		// This has the effect of injecting the nvidia-container-runtime-hook.
		return nvidiaHookLegacy
	}
	return nvidiaHookNone
}

func nvidiaVisibleDevsEnvVar(envs []string, kind nvidiaHookKind) string {
	if kind != nvidiaHookCDI {
		nvd, _ := EnvVar(envs, nvidiaVisibleDevsEnv)
		return nvd
	}
	// After
	// https://github.com/NVIDIA/nvidia-container-toolkit/commit/88ad42ccd16a3ba6fd7867511d4070aa8111b8fa,
	// when Docker communicates with nvidia-container-toolkit via CDI, the
	// latter always appends a "NVIDIA_VISIBLE_DEVICES=void" environment
	// variable to the container spec, which we want to ignore.
	const prefix = nvidiaVisibleDevsEnv + "="
	nvds := make([]string, 0, 2)
	for _, env := range envs {
		if strings.HasPrefix(env, prefix) {
			nvds = append(nvds, env[len(prefix):])
		}
	}
	if len(nvds) == 0 {
		return ""
	}
	if len(nvds) > 1 && nvds[len(nvds)-1] == "void" {
		return nvds[len(nvds)-2]
	}
	return nvds[len(nvds)-1]
}

// ParseNvidiaVisibleDevices parses NVIDIA_VISIBLE_DEVICES env var and returns
// the devices specified in it. This can be passed to nvidia-container-cli.
//
// Precondition: GPUFunctionalityRequestedViaHook(spec, conf).
func ParseNvidiaVisibleDevices(spec *specs.Spec, conf *config.Config) (string, error) {
	hook := findNvidiaHook(spec, conf)
	nvd := nvidiaVisibleDevsEnvVar(spec.Process.Env, hook)
	if nvd == "none" {
		return "", nil
	}
	if nvd == "all" {
		return "all", nil
	}

	for _, gpuDev := range strings.Split(nvd, ",") {
		// Validate gpuDev. We only support the following formats for now:
		// * GPU indices (e.g. 0,1,2)
		// * GPU UUIDs (e.g. GPU-fef8089b)
		// * MIG UUIDs (e.g. MIG-<UUID>)
		// * Legacy MIG identifiers (e.g. MIG-GPU-<UUID>/<GI>/<CI>)
		// * MIG indices (e.g. 0:1)
		if strings.HasPrefix(gpuDev, "GPU-") {
			continue
		}
		if isNvidiaMIGDevice(gpuDev) {
			// With CDI, the spec lists the nvcap devices of a MIG device,
			// and the variable does not choose MIG devices.
			if hook != nvidiaHookLegacy {
				return "", fmt.Errorf("MIG device %q in NVIDIA_VISIBLE_DEVICES %q needs the legacy NVIDIA runtime hook", gpuDev, nvd)
			}
			if !nvidiaMIGUUIDRegex().MatchString(gpuDev) && !nvidiaMIGIndexRegex().MatchString(gpuDev) {
				return "", fmt.Errorf("invalid MIG device %q in NVIDIA_VISIBLE_DEVICES %q", gpuDev, nvd)
			}
			continue
		}
		_, err := strconv.ParseUint(gpuDev, 10, 32)
		if err != nil {
			return "", fmt.Errorf("invalid %q in NVIDIA_VISIBLE_DEVICES %q: %w", gpuDev, nvd, err)
		}
	}
	return nvd, nil
}

// NVProxyDriverCapsAllowed returns the driver capabilities allowed by the
// configuration, irrespective of what a container requests.
// This should be used to determine the bounding set of driver capabilities
// that a container can request.
func NVProxyDriverCapsAllowed(conf *config.Config) (nvconf.DriverCaps, error) {
	// Construct the set of allowed driver capabilities.
	allowedDriverCaps, hasAll, err := nvconf.DriverCapsFromString(conf.NVProxyAllowedDriverCapabilities)
	if err != nil {
		return 0, fmt.Errorf("invalid set of allowed NVIDIA driver capabilities %q: %w", conf.NVProxyAllowedDriverCapabilities, err)
	}
	// allowedDriverCaps is already a subset of `nvconf.SupportedDriverCaps`
	// as this was checked by `config.Config.validate`.
	if hasAll {
		allowedDriverCaps |= nvconf.AllContainerDriverCaps
	}
	// GPUDirect RDMA requires the privileged CapRDMA capability to export GPU
	// memory to a dma-buf fd. There is no container-facing driver-capability
	// flag for it, so enable it implicitly whenever RDMA passthrough is on.
	if conf.RDMAProxy {
		allowedDriverCaps |= nvconf.CapRDMA
	}
	return allowedDriverCaps, nil
}

// NvidiaMIGMonitorRequestedViaHook returns true if the container asks the
// legacy NVIDIA runtime hook for the mig/monitor nvcap through
// NVIDIA_MIG_MONITOR_DEVICES. It returns an error if the value is not "all",
// if the spec does not allow every device, or if the mig-monitor driver
// capability is not allowed.
func NvidiaMIGMonitorRequestedViaHook(spec *specs.Spec, conf *config.Config) (bool, error) {
	if spec.Process == nil || !GPUFunctionalityRequestedViaHook(spec, conf) || findNvidiaHook(spec, conf) != nvidiaHookLegacy {
		return false, nil
	}
	devices, _ := EnvVar(spec.Process.Env, nvidiaMIGMonitorDevsEnv)
	if devices == "" {
		return false, nil
	}
	if devices != "all" {
		return false, fmt.Errorf("unsupported %s %q, want \"all\"", nvidiaMIGMonitorDevsEnv, devices)
	}
	if !AllDevicesAllowed(spec) {
		return false, fmt.Errorf("%s is set in a container whose spec does not allow every device", nvidiaMIGMonitorDevsEnv)
	}
	allowedDriverCaps, err := NVProxyDriverCapsAllowed(conf)
	if err != nil {
		return false, err
	}
	if allowedDriverCaps&nvconf.CapMIGMonitor == 0 {
		return false, fmt.Errorf("%s is set, but mig-monitor is not in --nvproxy-allowed-driver-capabilities", nvidiaMIGMonitorDevsEnv)
	}
	return true, nil
}

// NVProxyDriverCapsFromEnv returns the driver capabilities requested by the
// application via the NVIDIA_DRIVER_CAPABILITIES env var. See
// nvidia-container-toolkit/cmd/nvidia-container-runtime-hook/container_config.go:getDriverCapabilities().
func NVProxyDriverCapsFromEnv(spec *specs.Spec, conf *config.Config) (nvconf.DriverCaps, error) {
	allowedDriverCaps, err := NVProxyDriverCapsAllowed(conf)
	if err != nil {
		return 0, err
	}

	// Extract the set of driver capabilities requested by the application.
	driverCapsEnvStr, ok := EnvVar(spec.Process.Env, nvidiaDriverCapsEnv)
	if !ok {
		// Nothing requested. Fallback to default configurations.
		if IsLegacyCudaImage(spec) {
			return allowedDriverCaps, nil
		}
		return nvconf.DefaultDriverCaps & allowedDriverCaps, nil
	}
	if len(driverCapsEnvStr) == 0 {
		// Empty. Fallback to nvconf.DefaultDriverCaps.
		return nvconf.DefaultDriverCaps & allowedDriverCaps, nil
	}
	envDriverCaps, enableAll, err := nvconf.DriverCapsFromString(driverCapsEnvStr)
	if err != nil {
		return 0, fmt.Errorf("invalid set of requested NVIDIA driver capabilities %q: %w", driverCapsEnvStr, err)
	}
	if enableAll {
		// The "all" keyword here is confusing but we need to match the behavior of
		// nvidia-container-toolkit:cmd/nvidia-container-runtime-hook/container_config.go:getDriverCapabilities.
		// If the environment variable contains "all", the intuitive thing to do
		// would be to expand it to mean "all allowed capabilities". Rather, in
		// nvidia-container-toolkit, it means "expand to the entire set of
		// capabilities, then silently drop all disallowed or unsupported
		// capabilities from this set".
		// We aim to be drop-in compatible with this behavior so we need to
		// implement it too, but log a warning when these behaviors result in a
		// different outcome.
		if intuitiveCaps := envDriverCaps | allowedDriverCaps; intuitiveCaps != allowedDriverCaps {
			log.Warningf("Container requested NVIDIA driver capabilities %q; this expands to %v which is a larger set than allowed capabilities (%v). The extra capabilities (%v) will be dropped.", driverCapsEnvStr, intuitiveCaps, allowedDriverCaps, intuitiveCaps&^allowedDriverCaps)
		}
		return allowedDriverCaps, nil
	}
	// Intersect what's requested with what's allowed.
	if driverCaps := allowedDriverCaps & envDriverCaps; driverCaps != envDriverCaps {
		return 0, fmt.Errorf(`disallowed driver capabilities requested: "%v" (allowed "%v"), update --nvproxy-allowed-driver-capabilities to allow them`, envDriverCaps, driverCaps)
	}
	return envDriverCaps, nil
}

// IsLegacyCudaImage returns true if spec represents a legacy CUDA image.
// See nvidia-container-toolkit/internal/config/image/cuda_image.go:IsLegacy().
func IsLegacyCudaImage(spec *specs.Spec) bool {
	cudaVersion, _ := EnvVar(spec.Process.Env, cudaVersionEnv)
	requireCuda, _ := EnvVar(spec.Process.Env, requireCudaEnv)
	return len(cudaVersion) > 0 && len(requireCuda) == 0
}

// removeNvproxyFrontendDevices removes regular Nvidia frontend devices from
// both o and n, since we handle these by remapping.
func removeNvproxyFrontendDevices(field, cName string, o, n []specs.LinuxDevice) ([]specs.LinuxDevice, []specs.LinuxDevice, error) {
	nvidiaDeviceRegex := regexp.MustCompile(`^nvidia(\d+)$`)
	shouldDelete := func(dev specs.LinuxDevice) bool {
		basename := filepath.Base(dev.Path)
		ms := nvidiaDeviceRegex.FindStringSubmatch(basename)
		if ms == nil {
			return false
		}
		minor, err := strconv.ParseUint(ms[1], 10, 32)
		if err != nil {
			return false
		}
		if minor > nvgpu.NV_MINOR_DEVICE_NUMBER_REGULAR_MAX {
			return false
		}
		return dev.Major == nvgpu.NV_MAJOR_DEVICE_NUMBER && dev.Minor == int64(minor)
	}
	o = slices.DeleteFunc(slices.Clone(o), shouldDelete)
	n = slices.DeleteFunc(slices.Clone(n), shouldDelete)
	return o, n, nil
}
