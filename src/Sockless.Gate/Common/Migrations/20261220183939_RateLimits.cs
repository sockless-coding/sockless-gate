using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sockless.Gate.Common.Migrations;

/// <inheritdoc />
public partial class _20261220183939_RateLimits : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "RateLimit",
            table: "Hosts",
            type: "text",
            nullable: false,
            defaultValue: "Off");

        migrationBuilder.AddColumn<string>(
            name: "RateLimit",
            table: "HostRoutes",
            type: "text",
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "RateLimit",
            table: "Hosts");

        migrationBuilder.DropColumn(
            name: "RateLimit",
            table: "HostRoutes");
    }
}
