using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sockless.Gate.Common.Migrations;

/// <inheritdoc />
public partial class _20261220184309_Maintenance : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<bool>(
            name: "Maintenance",
            table: "Hosts",
            type: "boolean",
            nullable: false,
            defaultValue: false);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "Maintenance",
            table: "Hosts");
    }
}
