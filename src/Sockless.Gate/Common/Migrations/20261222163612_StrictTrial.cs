using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sockless.Gate.Common.Migrations;

/// <inheritdoc />
public partial class _20261222163612_StrictTrial : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "TrialMatches",
            columns: table => new
            {
                Day = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                HostId = table.Column<Guid>(type: "uuid", nullable: false),
                Path = table.Column<string>(type: "text", nullable: false),
                Rule = table.Column<string>(type: "text", nullable: false),
                Description = table.Column<string>(type: "text", nullable: false),
                Requests = table.Column<long>(type: "bigint", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_TrialMatches", x => new { x.HostId, x.Day, x.Path, x.Rule });
            });

        migrationBuilder.CreateTable(
            name: "TrialPosition",
            columns: table => new
            {
                Id = table.Column<int>(type: "integer", nullable: false),
                AlertId = table.Column<long>(type: "bigint", nullable: false),
                At = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_TrialPosition", x => x.Id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_TrialMatches_Day",
            table: "TrialMatches",
            column: "Day");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "TrialMatches");

        migrationBuilder.DropTable(
            name: "TrialPosition");
    }
}
