namespace AegisSDS.Core.Vault;

/// <summary>The master password did not unlock the vault.</summary>
public sealed class WrongMasterPasswordException : Exception
{
    public WrongMasterPasswordException() : base("Incorrect master password.") { }
}

/// <summary>An operation needed the vault to be unlocked.</summary>
public sealed class VaultLockedException : InvalidOperationException
{
    public VaultLockedException() : base("The vault is locked.") { }
}
