namespace Credfeto.Keys.Services;

public enum KeyManagementStatus
{
    Success,
    InvalidRequest,
    InvalidChallenge,
    InvalidKey,
    UnsupportedKeyType,
    InvalidSignature,
    NotFound,
    AlreadyExists,
}
