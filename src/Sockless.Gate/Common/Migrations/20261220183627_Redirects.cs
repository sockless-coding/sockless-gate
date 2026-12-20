using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sockless.Gate.Common.Migrations;

/// <inheritdoc />
public partial class _20261220183627_Redirects : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<bool>(
            name: "RedirectKeepsPath",
            table: "Hosts",
            type: "boolean",
            nullable: false,
            defaultValue: true);

        migrationBuilder.AddColumn<bool>(
            name: "RedirectPermanent",
            table: "Hosts",
            type: "boolean",
            nullable: false,
            defaultValue: false);

        migrationBuilder.AddColumn<string>(
            name: "RedirectTo",
            table: "Hosts",
            type: "text",
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "RedirectKeepsPath",
            table: "Hosts");

        migrationBuilder.DropColumn(
            name: "RedirectPermanent",
            table: "Hosts");

        migrationBuilder.DropColumn(
            name: "RedirectTo",
            table: "Hosts");
    }
}
