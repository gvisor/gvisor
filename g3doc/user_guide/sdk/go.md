# API Reference

> [!WARNING] **EXPERIMENTAL:** The APIs and tools described here are
> experimental and are **not meant for production use**.

The gVisor Go SDK (package `sandbox`) provides a simple API for creating gVisor
sandboxes and executing commands inside them.

To use the SDK, you must have `runsc` installed on your system. Refer to the
[Installation Guide](/docs/user_guide/install/) for instructions.

## Import

```go
import "gvisor.dev/gvisor/sandboxexec/sandbox"
```

## Functions

### New

```go
func New(ctx context.Context, opts ...Option) (*Sandbox, error)
```

Spawns a new sandbox as a subprocess. The sandbox will be started and running in
detached mode.

**Parameters:**

*   `ctx`: Context for the execution.
*   `opts`: Variadic list of options to configure the sandbox.

**Returns:**

*   `*Sandbox`: A pointer to the created `Sandbox` object.
*   `error`: An error if the sandbox creation fails.

## Types

### Sandbox

`Sandbox` represents a running gVisor sandbox.

#### Exec

```go
func (s *Sandbox) Exec(ctx context.Context, cmd string, opts ...string) (stdout string, stderr string, err error)
```

Runs commands inside the running sandbox as long as the Sandbox is running.

**Parameters:**

*   `ctx`: Context for the execution.
*   `cmd`: The command to execute (e.g., `"uname"`, `"ls"`).
*   `opts`: Arguments for the command.

**Returns:**

*   `stdout`: Standard output of the command.
*   `stderr`: Standard error of the command.
*   `err`: Error if the execution fails.

#### Close

```go
func (s *Sandbox) Close(ctx context.Context) error
```

Kills the sandbox processes and cleans up the state directory.

**Parameters:**

*   `ctx`: Context for the execution.

**Returns:**

*   `error`: An error if cleanup fails.

#### Bundle

```go
func (s *Sandbox) Bundle() string
```

Returns the path to the OCI bundle directory for this sandbox.

#### Start

```go
func (s *Sandbox) Start(ctx context.Context) error
```

Starts the init process of a sandbox that `New` created with
`WithDeferredStart`. For any other sandbox, it returns an error.

*   **`ctx`**: Context for the `runsc start` call.
*   **Returns**: An error if the init process does not start.

#### PID

```go
func (s *Sandbox) PID() int
```

Returns the host PID of the sandbox process, which runs gVisor's kernel, if
`New` created the sandbox with `WithDeferredStart`. Otherwise it returns 0.
Joining the namespaces of this process or tracing it runs code outside the
sandbox. It has the capabilities that gVisor's kernel needs, in its own user
namespace when `runsc` runs without root. They are not those of the commands in
the sandbox. Limits and cgroup moves applied to it do not cover the workload,
whose threads run in other host processes. The PID is stale once the sandbox
stops.

### Option

`Option` is a function type used to configure a sandbox.

```go
type Option func(*Options)
```

### Options

`Options` holds the configuration for a Sandbox.

```go
type Options struct {
    // Has unexported fields
}
```

### WithRuntimeDir

```go
func WithRuntimeDir(runtimeDir string) Option
```

Sets a custom runtime directory where bundle and state files are written.

### WithID

```go
func WithID(id string) Option
```

Sets a specific sandbox ID. If not set, a unique ID will be generated
automatically.

### WithDeferredStart

```go
func WithDeferredStart() Option
```

Makes `New` create the sandbox without starting its init process, so no program
runs inside the sandbox until `Start`. Until then, `Exec` does not run the
command and reports a non-zero exit code. The option does not work with
`WithSnapshot`.

### WithNetworking

```go
func WithNetworking(enabled bool) Option
```

Configures whether networking is enabled inside the sandbox.

> [!IMPORTANT] Enabling networking requires running as root.

--------------------------------------------------------------------------------

For a practical example, see the [Quickstart](/docs/sdk/go/quickstart/).
