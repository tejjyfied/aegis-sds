using AegisSDS.Core.Scanning;

namespace AegisSDS.App.ViewModels;

/// <summary>Words and colours for a security rating, shared by the scanner and the dashboard.</summary>
public static class RatingDisplay
{
    public static string Text(SecurityRating? rating) => rating switch
    {
        SecurityRating.Good => "Good shape",
        SecurityRating.NeedsAttention => "Needs attention",
        SecurityRating.AtRisk => "At risk",
        _ => "No score yet",
    };

    public static string Color(SecurityRating? rating) => rating switch
    {
        SecurityRating.Good => "#22C58B",
        SecurityRating.NeedsAttention => "#F2B84B",
        SecurityRating.AtRisk => "#F2616B",
        _ => "#8B93A5",
    };
}
