using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sockless.Gate.Common.Migrations;

/// <inheritdoc />
public partial class _20261218202931_RuleExceptions : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "RuleExceptions",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uuid", nullable: false),
                HostId = table.Column<Guid>(type: "uuid", nullable: false),
                Rule = table.Column<string>(type: "text", nullable: false),
                PathPrefix = table.Column<string>(type: "text", nullable: false),
                Description = table.Column<string>(type: "text", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_RuleExceptions", x => x.Id);
                table.ForeignKey(
                    name: "FK_RuleExceptions_Hosts_HostId",
                    column: x => x.HostId,
                    principalTable: "Hosts",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateIndex(
            name: "IX_RuleExceptions_HostId_Rule_PathPrefix",
            table: "RuleExceptions",
            columns: new[] { "HostId", "Rule", "PathPrefix" },
            unique: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "RuleExceptions");
    }
}
