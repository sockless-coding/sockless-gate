using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sockless.Gate.Common;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Hosts;

[Authorize(Capabilities.ManageHosts)]
public sealed class CreateHostModel(GateDbContext db, RoutingChange routing, IOptions<GateOptions> options) : HostFormPage(db, options.Value)
{
    public async Task OnGetAsync(CancellationToken ct)
    {
        await LoadChoicesAsync(ct);
        Input.Certificate = CertificateChoices.FirstOrDefault()?.Value ?? "";
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (ModelState.IsValid)
        {
            var host = Input.NewHost();
            var first = false;
            var violations = await routing.ApplyAsync(state =>
            {
                first = state.Hosts.Count == 0;
                state.Hosts.Add(host);
                return new("host.created", host.Name, null, host.Snapshot());
            }, ct);

            if (violations.Count == 0)
            {
                // Until there is a first host, Traefik gets errors and polls less and less often.
                this.Notify($"{host.Name} was added. Traefik picks it up within {(first ? "a minute" : "a few seconds")}.");
                return Redirect($"/hosts/{host.Id}");
            }

            this.AddViolations(violations, Input, host.Id);
        }

        await LoadChoicesAsync(ct);
        return Page();
    }
}
