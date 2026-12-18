using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sockless.Gate.Common.Migrations;

/// <inheritdoc />
public partial class _20261218182633_CrowdSecOutage : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "CrowdSecOutage",
            table: "Hosts",
            type: "text",
            nullable: true);

        migrationBuilder.CreateTable(
            name: "Settings",
            columns: table => new
            {
                Id = table.Column<int>(type: "integer", nullable: false),
                CrowdSecOutage = table.Column<string>(type: "text", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Settings", x => x.Id);
            });

        migrationBuilder.InsertData(
            table: "Settings",
            columns: new[] { "Id", "CrowdSecOutage" },
            values: new object[] { 1, "Block" });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "Settings");

        migrationBuilder.DropColumn(
            name: "CrowdSecOutage",
            table: "Hosts");
    }
}
