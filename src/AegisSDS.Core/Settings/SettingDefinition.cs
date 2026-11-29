namespace AegisSDS.Core.Settings;

public enum SettingKind
{
    /// <summary>On or off.</summary>
    Toggle,

    /// <summary>One value from a fixed list. Anything not in the list is refused, which is how hard limits work.</summary>
    Choice,

    /// <summary>Free text, checked by the definition's validator.</summary>
    Text,
}

/// <summary>Simple mode only offers Recommended options. Advanced mode also offers Extended ones.</summary>
public enum OptionTier { Recommended, Extended }

/// <summary>
/// One allowed value. <paramref name="Warning"/> is set when choosing it makes the user less safe than the recommended range:
/// the change is still allowed, but needs a confirmation and is written to the Activity Log.
/// </summary>
public sealed record SettingOption(object Value, string Label, OptionTier Tier = OptionTier.Recommended, string? Warning = null)
{
    public bool WeakensSecurity => Warning is not null;
}

/// <summary>
/// Describes one setting. The Settings page is drawn from these, so adding a setting means adding one definition.
/// </summary>
public sealed record SettingDefinition
{
    public required string Id { get; init; }
    public required string Section { get; init; }
    public required string Title { get; init; }

    /// <summary>One or two plain sentences: what it does and why it matters.</summary>
    public required string Description { get; init; }

    public required SettingKind Kind { get; init; }

    /// <summary>bool for toggles, int or string for choices, string for text.</summary>
    public required object Default { get; init; }

    /// <summary>The allowed values, for choices.</summary>
    public IReadOnlyList<SettingOption> Options { get; init; } = Array.Empty<SettingOption>();

    /// <summary>For toggles: the value that is less safe (for example "off"), with the warning shown before it is chosen.</summary>
    public bool? UnsafeToggleValue { get; init; }
    public string? UnsafeToggleWarning { get; init; }

    /// <summary>For text: returns a plain error message, or null if the value is fine.</summary>
    public Func<string, string?>? Validate { get; init; }

    /// <summary>For text: the value is a folder, so the Settings page shows "Choose folder…" instead of a text box.</summary>
    public bool IsFolder { get; init; }

    /// <summary>For text: what an empty value means, for example "Next to each file".</summary>
    public string? EmptyText { get; init; }

    /// <summary>Only shown when "Show advanced settings" is on.</summary>
    public bool AdvancedOnly { get; init; }

    /// <summary>Kept in the settings file but never shown on the Settings page (for example "first run done").</summary>
    public bool Hidden { get; init; }

    /// <summary>Shown under the setting, for example "Applies after you restart Aegis SDS".</summary>
    public string? Note { get; init; }

    /// <summary>Plain text for a value, used in the Activity Log and on the Settings page.</summary>
    public string Describe(object? value)
    {
        if (value is null) return "(none)";
        return Kind switch
        {
            SettingKind.Toggle => value is true ? "On" : "Off",
            SettingKind.Choice => Options.FirstOrDefault(o => Equals(o.Value, value))?.Label ?? value.ToString() ?? "",
            _ => value is string s && s.Length == 0 ? (EmptyText ?? "(not set)") : value.ToString() ?? "",
        };
    }

    /// <summary>The warning to show before <paramref name="value"/> is applied, or null if it is not less safe.</summary>
    public string? WarningFor(object value) => Kind switch
    {
        SettingKind.Toggle when UnsafeToggleValue is bool unsafeValue && Equals(value, unsafeValue) => UnsafeToggleWarning,
        SettingKind.Choice => Options.FirstOrDefault(o => Equals(o.Value, value))?.Warning,
        _ => null,
    };

    /// <summary>Refusal reason, or null if the value is allowed.</summary>
    public string? Check(object? value)
    {
        switch (Kind)
        {
            case SettingKind.Toggle:
                return value is bool ? null : "This setting must be on or off.";
            case SettingKind.Choice:
                return Options.Any(o => Equals(o.Value, value)) ? null : "That value is not one of the allowed choices.";
            case SettingKind.Text:
                if (value is not string text) return "This setting must be text.";
                return Validate?.Invoke(text);
            default:
                return "Unknown setting type.";
        }
    }
}
