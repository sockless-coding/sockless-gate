using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sockless.Gate.Common.Migrations;

/// <inheritdoc />
public partial class _20261222202046_WeeklySummary : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<DateTimeOffset>(
            name: "SummarySentFor",
            table: "AlertSettings",
            type: "timestamp with time zone",
            nullable: true);

        migrationBuilder.AddColumn<bool>(
            name: "WeeklySummary",
            table: "AlertSettings",
            type: "boolean",
            nullable: false,
            defaultValue: false);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "SummarySentFor",
            table: "AlertSettings");

        migrationBuilder.DropColumn(
            name: "WeeklySummary",
            table: "AlertSettings");
    }
}
