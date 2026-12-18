using Microsoft.AspNetCore.Mvc.ModelBinding;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Common;

public static class PageExtensions
{
    /// <summary>Shows violations next to the form field they belong to, or in the summary when the form has no such field.</summary>
    public static void AddViolations(this PageModel page, IEnumerable<RuleViolation> violations, object input, Guid? hostId = null)
    {
        // The edited host first: when two hosts share a problem, it should appear on this form's field.
        foreach (var violation in violations.OrderByDescending(v => v.HostId == hostId).DistinctBy(v => v.Message))
        {
            var mine = violation.HostId is null || violation.HostId == hostId;
            var key = mine && input.GetType().GetProperty(violation.Field) is not null ? $"Input.{violation.Field}" : "";
            page.ModelState.AddModelError(key, violation.Message);
        }
    }

    public static void Notify(this PageModel page, string message) => page.TempData["Notice"] = message;

    public static bool HasError(this ModelStateDictionary state, string key) =>
        state.TryGetValue(key, out var entry) && entry.Errors.Count > 0;
}
