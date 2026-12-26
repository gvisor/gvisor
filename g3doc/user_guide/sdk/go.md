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
func (s *Sandbox) Exec(ctx context.Context, argv []string, opts ...ExecOption) (*ExecResult, error)
```

Runs a command inside the sandbox and waits for it to exit.

**Parameters:**

*   `ctx`: Context for the execution.
*   `argv`: The command and its arguments (e.g., `[]string{"ls", "-l"}`).
*   `opts`: Options for this execution.

**Returns:**

*   `*ExecResult`: The standard output, standard error and exit code of the
    command. A non-zero exit is reported here.
*   `error`: An error if the command did not run.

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

### WithNetwork

```go
func WithNetwork(mode NetworkMode) Option
```

Sets the network mode of the sandbox: `NetworkModeNone` (the default),
`NetworkModeHost` or `NetworkModeSandbox`.

> [!IMPORTANT] `NetworkModeSandbox` requires running as root.

### WithoutHostBinaryMounts

```go
func WithoutHostBinaryMounts() Option
```

Omits the read-only binds of the host's binary and library directories (`/bin`,
`/usr`, `/lib`, `/lib64` and `/etc/alternatives`).

--------------------------------------------------------------------------------

For a practical example, see the [Quickstart](/docs/sdk/go/quickstart/).
