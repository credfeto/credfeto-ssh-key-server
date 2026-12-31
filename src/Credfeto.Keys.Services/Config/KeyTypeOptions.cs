using System.Diagnostics;

namespace Credfeto.Keys.Services.Config;

[DebuggerDisplay("Allowed: {Allowed}")]
public sealed class KeyTypeOptions
{
    // Must be a plain settable (not init) property for the Configuration Binding Source
    // Generator; see ChallengeOptions. Null or empty means every supported type, in the
    // default order (SshKeyTypes.Supported). An array is replaced, not appended to, by the
    // binder, so a configured list is exactly what is allowed.
    public string[]? Allowed { get; set; }
}
