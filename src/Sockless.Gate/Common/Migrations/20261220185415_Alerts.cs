using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sockless.Gate.Common.Migrations;

/// <inheritdoc />
public partial class _20261220185415_Alerts : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "Alerts",
            columns: table => new
            {
                Key = table.Column<string>(type: "text", nullable: false),
                Kind = table.Column<int>(type: "integer", nullable: false),
                Title = table.Column<string>(type: "text", nullable: false),
                Message = table.Column<string>(type: "text", nullable: false),
                Stage = table.Column<int>(type: "integer", nullable: false),
                FirstSeen = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                LastSeen = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                AnnouncedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Alerts", x => x.Key);
            });

        migrationBuilder.CreateTable(
            name: "AlertSettings",
            columns: table => new
            {
                Id = table.Column<int>(type: "integer", nullable: false),
                WebhookFormat = table.Column<string>(type: "text", nullable: false),
                ProtectedWebhookUrl = table.Column<string>(type: "text", nullable: false),
                WebhookHost = table.Column<string>(type: "text", nullable: false),
                MailServer = table.Column<string>(type: "text", nullable: false),
                MailPort = table.Column<int>(type: "integer", nullable: false),
                MailSecurity = table.Column<string>(type: "text", nullable: false),
                MailUser = table.Column<string>(type: "text", nullable: false),
                ProtectedMailPassword = table.Column<string>(type: "text", nullable: false),
                MailFrom = table.Column<string>(type: "text", nullable: false),
                MailTo = table.Column<string>(type: "text", nullable: false),
                Muted = table.Column<int[]>(type: "integer[]", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_AlertSettings", x => x.Id);
            });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "Alerts");

        migrationBuilder.DropTable(
            name: "AlertSettings");
    }
}
