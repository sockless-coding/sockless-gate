using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.SignInServices;

/// <summary>Adds, changes or removes a service that visitors sign in to before they reach a host.</summary>
[Authorize(Capabilities.ManagePolicies)]
public sealed class EditSignInServiceModel(GateDbContext db, RoutingChange routing) : PageModel
{
    public sealed class ServiceInput
    {
        [Required(ErrorMessage = "Enter a name."), StringLength(60)]
        public string Name { get; set; } = "";

        [Required(ErrorMessage = "Enter the address that Traefik asks."), StringLength(500)]
        public string Address { get; set; } = "";
        public string? ResponseHeaders { get; set; }
    }

    [BindProperty(SupportsGet = true)] public Guid? Id { get; set; }
    [BindProperty] public ServiceInput Input { get; set; } = new();

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (Id is null)
            return Page();
        if (await db.SignInServices.AsNoTracking().FirstOrDefaultAsync(s => s.Id == Id, ct) is not { } service)
            return NotFound();
        Input = new() { Name = service.Name, Address = service.Address, ResponseHeaders = string.Join("\n", service.ResponseHeaders) };
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (!ModelState.IsValid)
            return Page();

        return Finish("Sign-in service saved. Choose it on the hosts that need it.", await routing.ApplyAsync(state =>
        {
            var name = Input.Name.Trim();
            if (state.SignInServices.Exists(s => s.Id != Id && string.Equals(s.Name, name, StringComparison.OrdinalIgnoreCase)))
                throw new ChangeRejectedException($"A sign-in service named '{name}' already exists.", nameof(Input.Name));

            SignInService service;
            object? before = null;
            if (Id is null)
            {
                state.SignInServices.Add(service = new() { Name = "", Address = "" });
            }
            else
            {
                service = Find(state);
                before = service.Snapshot();
            }

            service.Name = name;
            service.Address = Input.Address.Trim();
            service.ResponseHeaders = [.. (Input.ResponseHeaders ?? "").Split([',', ' ', ';', '\n', '\r', '\t'], StringSplitOptions.RemoveEmptyEntries).Distinct(StringComparer.OrdinalIgnoreCase)];
            return new(before is null ? "sign-in-service.created" : "sign-in-service.updated", name, before, service.Snapshot());
        }, ct));
    }

    public async Task<IActionResult> OnPostDeleteAsync(CancellationToken ct)
    {
        ModelState.Clear();
        return Finish("Sign-in service deleted.", await routing.ApplyAsync(state =>
        {
            var service = Find(state);
            // Removing it from the host as well would open the site to everyone.
            if (state.Hosts.Find(h => h.SignInServiceId == Id) is { } user)
                throw new ChangeRejectedException($"'{service.Name}' still protects {user.Name}. Change that host first.");
            state.SignInServices.Remove(service);
            return new("sign-in-service.deleted", service.Name, service.Snapshot(), null);
        }, ct));
    }

    private SignInService Find(RoutingState state) => state.SignInServices.Find(s => s.Id == Id) ?? throw new ChangeRejectedException("This sign-in service no longer exists.");

    private IActionResult Finish(string notice, IReadOnlyList<RuleViolation> violations)
    {
        if (violations.Count > 0)
        {
            this.AddViolations(violations, Input);
            return Page();
        }

        this.Notify(notice);
        return Redirect("/sign-in-services");
    }
}
