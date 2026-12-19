using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sockless.Gate.Common.Migrations;

/// <inheritdoc />
public partial class _20261219083525_PolicyAllowedRanges : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<List<string>>(
            name: "AllowedRanges",
            table: "AccessPolicies",
            type: "text[]",
            nullable: false,
            defaultValueSql: "'{}'"); // existing policies have none

        migrationBuilder.UpdateData(
            table: "AccessPolicies",
            keyColumn: "Id",
            keyValue: new Guid("00000000-0000-0000-0000-000000000001"),
            column: "AllowedRanges",
            value: new List<string>());

        migrationBuilder.UpdateData(
            table: "AccessPolicies",
            keyColumn: "Id",
            keyValue: new Guid("00000000-0000-0000-0000-000000000002"),
            column: "AllowedRanges",
            value: new List<string>());
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "AllowedRanges",
            table: "AccessPolicies");
    }
}
