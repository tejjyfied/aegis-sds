namespace AegisSDS.Core.Vault;

/// <summary>One saved login. Only exists in memory while the vault is unlocked.</summary>
public sealed record VaultEntry(
    Guid Id,
    string Title,
    string Username,
    string Password,
    string Url,
    string Notes,
    DateTime CreatedUtc,
    DateTime UpdatedUtc);
