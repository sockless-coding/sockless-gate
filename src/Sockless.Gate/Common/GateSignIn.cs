using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Sockless.Gate.Domain;

namespace Sockless.Gate.Common;

/// <summary>Puts the stored role in the cookie. For users from an OpenID Connect provider it is stored at every sign-in.</summary>
public sealed class GateClaimsFactory(UserManager<GateUser> users, IOptions<IdentityOptions> options)
    : UserClaimsPrincipalFactory<GateUser>(users, options)
{
    protected override async Task<ClaimsIdentity> GenerateClaimsAsync(GateUser user)
    {
        var identity = await base.GenerateClaimsAsync(user);
        identity.AddClaim(new Claim(Options.ClaimsIdentity.RoleClaimType, user.Role.ToString()));
        return identity;
    }
}

public sealed class EnabledUsersOnly : IUserConfirmation<GateUser>
{
    public Task<bool> IsConfirmedAsync(UserManager<GateUser> manager, GateUser user) => Task.FromResult(user.Enabled);
}
