namespace AegisSDS.Core.Scanning;

/// <summary>Accounts and sign-in checks.</summary>
public static partial class BuiltInChecks
{
    internal static CheckOutcome AdminUser(ISystemProbe probe) => probe.GetCurrentUserAdminStatus() switch
    {
        AdminStatus.Standard => CheckOutcome.Pass("You are using a standard account day to day, so a harmful program cannot easily change Windows."),
        AdminStatus.Administrator => CheckOutcome.Warn(
            "You are signed in with an administrator account. Anything harmful you open runs with power to change the whole PC.",
            "Make a separate standard account for everyday work and keep the administrator account for installing programs."),
        _ => CheckOutcome.Unknown("Could not tell whether this account is an administrator."),
    };

    internal static CheckOutcome AdminCount(ISystemProbe probe)
    {
        var admins = probe.GetLocalAdministrators();
        if (admins is null) return CheckOutcome.Unknown("The list of administrator accounts could not be read.");
        return admins.Count <= 2
            ? CheckOutcome.Pass($"{Plural(admins.Count, "account has", "accounts have")} administrator rights.").WithItems(admins)
            : CheckOutcome.Warn($"{admins.Count} accounts have administrator rights. Each one is another way to take over the PC.",
                "Remove administrator rights from accounts that do not need them (make them standard users).").WithItems(admins);
    }

    internal static CheckOutcome BuiltInAdministrator(ISystemProbe probe)
    {
        IReadOnlyList<IReadOnlyDictionary<string, object?>> accounts;
        try
        {
            accounts = probe.Query(CimV2, "SELECT Name, SID, Disabled FROM Win32_UserAccount WHERE LocalAccount=True");
        }
        catch (ProbeUnavailableException)
        {
            return CheckOutcome.Unknown("The list of user accounts could not be read.");
        }

        // The built-in Administrator always has an ID ending in -500, even if renamed.
        var admin = accounts.FirstOrDefault(a => Str(a, "SID").EndsWith("-500", StringComparison.Ordinal));
        if (admin is null) return CheckOutcome.Unknown("The built-in Administrator account was not found.");
        return Bool(admin, "Disabled") == false
            ? CheckOutcome.Warn("The built-in Administrator account is switched on. Attackers know its name and try passwords on it first.",
                "Switch it off and use your own administrator account instead.")
            : CheckOutcome.Pass("The built-in Administrator account is switched off.");
    }

    internal static CheckOutcome AutoLogon(ISystemProbe probe)
    {
        const string key = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
        bool auto = probe.GetString(RegHive.LocalMachine, key, "AutoAdminLogon") == "1";
        // Only whether a stored password exists is checked. Its content is never read.
        bool storedPassword = probe.ValueExists(RegHive.LocalMachine, key, "DefaultPassword");

        if (storedPassword)
            return CheckOutcome.Fail(
                "A Windows password is stored in plain text in the registry for automatic sign-in. Any program on this PC can read it.",
                "Turn off automatic sign-in and remove the stored password, then change that account's password.");
        if (auto)
            return CheckOutcome.Fail("Windows signs in automatically, so anyone who switches the PC on is signed in without a password.",
                "Turn off automatic sign-in, so a password (or PIN) is needed.");
        return CheckOutcome.Pass("Windows does not sign in automatically.");
    }

    internal static CheckOutcome PasswordPolicy(ISystemProbe probe)
    {
        var policy = probe.GetPasswordPolicy();
        if (policy is null) return CheckOutcome.Unknown("The password rules could not be read.");

        var issues = new List<string>();
        if (policy.MinimumLength < 8) issues.Add(policy.MinimumLength == 0 ? "no minimum password length" : $"a minimum password length of only {policy.MinimumLength}");
        if (policy.LockoutThreshold == 0) issues.Add("no lock-out after wrong passwords");

        return issues.Count == 0
            ? CheckOutcome.Pass($"Local passwords must be at least {policy.MinimumLength} characters, and accounts lock after {policy.LockoutThreshold} wrong tries.")
            : CheckOutcome.Warn($"Local accounts have {string.Join(" and ", issues)}. This applies to accounts on this PC, not to Microsoft accounts.",
                "Set a minimum length of at least 8 and a lock-out after about 10 wrong tries.");
    }

    // ---------- Guidance ----------

    internal static readonly Guidance AdminUserHelp = new(
        "On an administrator account, anything you open can install programs and change Windows. On a standard account, Windows asks for the administrator password first.",
        new[] { "Open Settings → Accounts → Other users.", "Add a new account for everyday work and leave it as a Standard user.",
                "Sign in with the new account day to day. Use the administrator password only when Windows asks for it." },
        "ms-settings:otherusers", "Open Other users");

    internal static readonly Guidance AdminCountHelp = new(
        "Every administrator account can change everything on the PC. Fewer of them means fewer ways in.",
        new[] { "Open Settings → Accounts → Other users.", "Choose each account that does not need full control, then Change account type → Standard User." },
        "ms-settings:otherusers", "Open Other users");

    internal static readonly Guidance BuiltInAdminHelp = new(
        "The built-in Administrator has the same name on every Windows PC, so attackers try it first.",
        new[] { "Make sure you have another administrator account you can sign in with.", "Then switch the built-in Administrator off (an IT person can do this, or use the PowerShell command below in an administrator window)." },
        PowerShell: "Get-LocalUser | Where-Object { $_.SID -like '*-500' } | Disable-LocalUser");

    internal static readonly Guidance AutoLogonHelp = new(
        "With automatic sign-in, anyone who switches the PC on is in, and the password is often stored where any program can read it.",
        new[] { "Open User Accounts (button below).", "Tick \"Users must enter a user name and password to use this computer\" and choose OK.",
                "Change the password of that account afterwards, because the old one may have been readable." },
        "netplwiz.exe", "Open User Accounts");

    internal static readonly Guidance PasswordPolicyHelp = new(
        "Short passwords are guessed quickly, and without a lock-out someone can keep guessing for ever.",
        new[] { "Ask your IT person to set the local password rules, or run the PowerShell command below in an administrator window.",
                "If you sign in with a Microsoft account, choose a strong password or PIN for it as well." },
        PowerShell: "net accounts /minpwlen:8 /lockoutthreshold:10");
}
