using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using Novell.Directory.Ldap;
using Sockless.Gate.Common;

namespace Sockless.Gate.Integrations.ActiveDirectory;

/// <param name="Id">The object's permanent identifier. Names can change and be used again.</param>
/// <param name="Account">The account name as the domain writes it, without the domain.</param>
/// <param name="Groups">Which of the groups that were asked about the user is in, directly or through other groups.</param>
public sealed record DirectoryUser(Guid Id, string Account, IReadOnlyCollection<string> Groups);

public enum DirectoryOutcome { Accepted, Refused, Unreachable }

public sealed record DirectoryAnswer(DirectoryOutcome Outcome, DirectoryUser? User = null);

public interface IActiveDirectory
{
    Task<DirectoryAnswer> AuthenticateAsync(string account, string password, CancellationToken ct);
}

/// <summary>
/// Checks a name and password with a domain controller by signing in as that user, always over TLS. The same connection
/// reads the user's groups, so Gate needs no account of its own in the domain.
/// </summary>
public sealed partial class ActiveDirectoryClient(IOptions<GateOptions> options, ILogger<ActiveDirectoryClient> logger) : IActiveDirectory
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(8);

    private readonly ActiveDirectoryOptions _settings = options.Value.ActiveDirectory;

    public async Task<DirectoryAnswer> AuthenticateAsync(string account, string password, CancellationToken ct)
    {
        // LDAP takes an empty password as "anonymous" and answers that all is well.
        if (password == "" || !AccountPattern().IsMatch(account))
            return new(DirectoryOutcome.Refused);

        foreach (var (server, port) in _settings.Controllers)
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(Limit);
            try
            {
                return await AskAsync(server, port, account, password, limit.Token);
            }
            catch (LdapException e) when (e.ResultCode == LdapException.InvalidCredentials)
            {
                // The other controllers are not asked: each would count another wrong password. The message has a code
                // for the reason, such as 52e for a wrong password, 532 for an expired one and 775 for a locked account.
                logger.LogInformation("{Server} refused the sign-in of {Account}: {Message}", server, account, e.LdapErrorMessage?.TrimEnd('\0', '\n'));
                return new(DirectoryOutcome.Refused);
            }
            catch (Exception e) when (e is LdapException or IOException or SocketException or AuthenticationException or InvalidOperationException ||
                (e is OperationCanceledException && !ct.IsCancellationRequested))
            {
                logger.LogWarning("The domain controller {Server} could not be used: {Message}", server, (e.InnerException ?? e).Message);
            }
        }

        return new(DirectoryOutcome.Unreachable);
    }

    private async Task<DirectoryAnswer> AskAsync(string server, int port, string account, string password, CancellationToken ct)
    {
        // The certificate is checked against the system's authorities and the server's name, which is the default.
        using var connection = new LdapConnection(new LdapConnectionOptions().UseSsl());
        await connection.ConnectAsync(server, port, ct);
        await connection.BindAsync($"{account}@{_settings.Domain}", password, ct);

        var root = string.Join(',', _settings.Domain.Split('.').Select(part => $"DC={part}"));
        var found = await SearchAsync(connection, root, LdapConnection.ScopeSub, $"(&(objectCategory=person)(objectClass=user)(sAMAccountName={Escape(account)}))", ["sAMAccountName", "objectGUID"], ct);
        if (found is not [var user])
            return new(DirectoryOutcome.Refused);

        // "name@domain" can also be another user's principal name. Signing in as exactly the object that was found makes
        // sure that the password belongs to it.
        await connection.BindAsync(user.Dn, password, ct);

        // The controller lists every group here, nested ones included, as security identifiers.
        var own = await SearchAsync(connection, user.Dn, LdapConnection.ScopeBase, "(objectClass=*)", ["tokenGroups"], ct);
        var memberOf = own is [var entry] ? Values(entry, "tokenGroups").Select(Convert.ToHexString).ToHashSet() : [];

        var names = string.Concat(_settings.Groups.Select(g => $"(sAMAccountName={Escape(g)})"));
        var groups = await SearchAsync(connection, root, LdapConnection.ScopeSub, $"(&(objectClass=group)(|{names}))", ["sAMAccountName", "objectSid"], ct);
        var held = groups.Where(g => Values(g, "objectSid").Any(sid => memberOf.Contains(Convert.ToHexString(sid))))
            .Select(g => g.GetStringValueOrDefault("sAMAccountName", "")).ToHashSet(StringComparer.OrdinalIgnoreCase);

        return new(DirectoryOutcome.Accepted, new(new Guid(Values(user, "objectGUID").Single()), user.GetStringValueOrDefault("sAMAccountName", account),
            [.. _settings.Groups.Where(held.Contains)]));
    }

    private static async Task<List<LdapEntry>> SearchAsync(LdapConnection connection, string root, int scope, string filter, string[] attributes, CancellationToken ct)
    {
        var results = await connection.SearchAsync(root, scope, filter, attributes, false, ct);
        List<LdapEntry> entries = [];
        while (await results.HasMoreAsync(ct))
        {
            try
            {
                entries.Add(await results.NextAsync(ct));
            }
            catch (LdapReferralException)
            {
                // Points to other parts of the forest, such as its DNS zones. They have no users.
            }
        }

        return entries;
    }

    private static byte[][] Values(LdapEntry entry, string attribute) => entry.Contains(attribute) ? entry.GetAttributeSet().GetAttribute(attribute).ByteValueArray : [];

    /// <summary>Keeps a value from changing the meaning of a filter (RFC 4515).</summary>
    internal static string Escape(string value) =>
        string.Concat(value.Select(c => c is '*' or '(' or ')' or '\\' or '\0' ? $"\\{(int)c:x2}" : c.ToString()));

    /// <summary>What account names can't contain in a domain is left out, so nothing else can be slipped in.</summary>
    [GeneratedRegex("""^[^"/\\\[\]:;|=,+*?<>@()\x00-\x1f]{1,64}\z""")]
    private static partial Regex AccountPattern();
}
