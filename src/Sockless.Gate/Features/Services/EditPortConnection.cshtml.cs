using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;
using Sockless.Gate.Integrations.Port;

namespace Sockless.Gate.Features.Services;

/// <summary>The address of Sockless Port and the token for this installation's stack. Both are tried before saving.</summary>
[Authorize(Capabilities.ManageServices)]
public sealed class EditPortConnectionModel(GateDbContext db, PortApi port, SecretVault vault) : PageModel
{
    public sealed class ConnectionInput
    {
        [Required(ErrorMessage = "Enter the address of Sockless Port.")]
        public string Url { get; set; } = "";
        [StringLength(200)]
        public string? Token { get; set; }
    }

    [BindProperty] public ConnectionInput Input { get; set; } = new();
    public bool Exists { get; private set; }

    public async Task OnGetAsync(CancellationToken ct)
    {
        if (await LoadAsync(ct) is { } connection)
            Input.Url = connection.Url;
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        var connection = await LoadAsync(ct);
        var url = Input.Url?.Trim().TrimEnd('/') ?? "";
        if (url != "" && (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https") || uri.UserInfo != "" || uri.Query != "" || uri.Fragment != ""))
            ModelState.AddModelError("Input.Url", "Enter the address as https://name or http://name:port.");

        // A saved token is only used for the address it was made for, or a changed address could collect it.
        var typed = Input.Token?.Trim() ?? "";
        var token = typed != "" ? typed : connection?.Url == url ? vault.Reveal(connection.ProtectedToken) : "";
        if (token == "")
            ModelState.AddModelError("Input.Token", connection is null ? "Enter the token." : "Enter the token again, because the address changed.");
        else if (!token.All(c => c is > ' ' and < (char)127))
            ModelState.AddModelError("Input.Token", "This is not a token.");
        if (!ModelState.IsValid)
            return Page();

        var answer = await port.TryAsync(url, token, ct);
        if (answer.Value is not { } stack)
        {
            ModelState.AddModelError("", answer.Problem);
            return Page();
        }

        var before = connection is null ? null : new { connection.Url };
        if (connection is null)
            db.PortConnections.Add(connection = new() { Url = url });
        connection.Url = url;
        connection.ProtectedToken = vault.Protect(token);
        db.Audit.Add(AuditEntry.For(User.Identity!.Name!, before is null ? "port.connected" : "port.updated", stack.Name, before, new { Url = url }));
        await db.SaveChangesAsync(ct);
        this.Notify($"Connected to the stack {stack.Name} in Sockless Port.");
        return Redirect("/services");
    }

    public async Task<IActionResult> OnPostDeleteAsync(CancellationToken ct)
    {
        if (await LoadAsync(ct) is { } connection)
        {
            db.PortConnections.Remove(connection);
            db.Audit.Add(AuditEntry.For(User.Identity!.Name!, "port.disconnected", "Sockless Port", new { connection.Url }, null));
            await db.SaveChangesAsync(ct);
        }

        this.Notify("Disconnected. Remove the token in Sockless Port too.");
        return Redirect("/services");
    }

    private async Task<PortConnection?> LoadAsync(CancellationToken ct)
    {
        var connection = await db.PortConnections.SingleOrDefaultAsync(ct);
        Exists = connection is not null;
        return connection;
    }
}
