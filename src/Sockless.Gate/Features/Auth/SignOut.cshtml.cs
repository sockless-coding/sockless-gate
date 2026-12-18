using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Features.Auth;

[Authorize]
public sealed class SignOutModel(SignInManager<GateUser> signIn) : PageModel
{
    public IActionResult OnGet() => Redirect("/hosts");

    public async Task<IActionResult> OnPostAsync()
    {
        await signIn.SignOutAsync();
        return Redirect("/sign-in");
    }
}
