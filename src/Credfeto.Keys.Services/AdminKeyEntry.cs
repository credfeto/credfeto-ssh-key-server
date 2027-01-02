using System;
using System.Diagnostics;

namespace Credfeto.Keys.Services;

[DebuggerDisplay("{Fingerprint} {KeyType} {KeyData} {Comment}")]
public sealed record AdminKeyEntry(Guid KeyId, string Fingerprint, string KeyType, string KeyData, string Comment);
