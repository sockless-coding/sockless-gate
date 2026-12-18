using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sockless.Gate.Common.Migrations;

/// <inheritdoc />
public partial class _20261218185419_FirewallLevel : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "FirewallLevel",
            table: "Hosts",
            type: "text",
            nullable: false,
            defaultValue: "Standard");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "FirewallLevel",
            table: "Hosts");
    }
}
