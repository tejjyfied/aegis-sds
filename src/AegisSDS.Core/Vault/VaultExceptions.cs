namespace AegisSDS.Core.Vault;

/// <summary>
/// The master password (or, for a vault with a key file, the password and key file together) did not unlock the vault.
/// The two cannot be told apart on purpose.
/// </summary>
public sealed class WrongMasterPasswordException : Exception
{
    public WrongMasterPasswordException() : base("Incorrect master password.") { }
}

/// <summary>An operation needed the vault to be unlocked.</summary>
public sealed class VaultLockedException : InvalidOperationException
{
    public VaultLockedException() : base("The vault is locked.") { }
}

/// <summary>This vault needs its key file as well as the master password.</summary>
public sealed class KeyFileRequiredException : Exception
{
    public KeyFileRequiredException() : base("This vault also needs its key file.") { }
}
