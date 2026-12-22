using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sockless.Gate.Common.Migrations;

/// <inheritdoc />
public partial class _20261222193202_TemporaryChanges : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<DateTimeOffset>(
            name: "MaintenanceUntil",
            table: "Hosts",
            type: "timestamp with time zone",
            nullable: true);

        migrationBuilder.AddColumn<Guid>(
            name: "TemporaryPolicyId",
            table: "Hosts",
            type: "uuid",
            nullable: true);

        migrationBuilder.AddColumn<DateTimeOffset>(
            name: "TemporaryPolicyUntil",
            table: "Hosts",
            type: "timestamp with time zone",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "TemporaryRanges",
            table: "AccessPolicies",
            type: "jsonb",
            nullable: false,
            defaultValueSql: "'[]'::jsonb");

        migrationBuilder.UpdateData(
            table: "AccessPolicies",
            keyColumn: "Id",
            keyValue: new Guid("00000000-0000-0000-0000-000000000001"),
            column: "TemporaryRanges",
            value: "[]");

        migrationBuilder.UpdateData(
            table: "AccessPolicies",
            keyColumn: "Id",
            keyValue: new Guid("00000000-0000-0000-0000-000000000002"),
            column: "TemporaryRanges",
            value: "[]");

        migrationBuilder.CreateIndex(
            name: "IX_Hosts_TemporaryPolicyId",
            table: "Hosts",
            column: "TemporaryPolicyId");

        migrationBuilder.AddForeignKey(
            name: "FK_Hosts_AccessPolicies_TemporaryPolicyId",
            table: "Hosts",
            column: "TemporaryPolicyId",
            principalTable: "AccessPolicies",
            principalColumn: "Id",
            onDelete: ReferentialAction.Restrict);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropForeignKey(
            name: "FK_Hosts_AccessPolicies_TemporaryPolicyId",
            table: "Hosts");

        migrationBuilder.DropIndex(
            name: "IX_Hosts_TemporaryPolicyId",
            table: "Hosts");

        migrationBuilder.DropColumn(
            name: "MaintenanceUntil",
            table: "Hosts");

        migrationBuilder.DropColumn(
            name: "TemporaryPolicyId",
            table: "Hosts");

        migrationBuilder.DropColumn(
            name: "TemporaryPolicyUntil",
            table: "Hosts");

        migrationBuilder.DropColumn(
            name: "TemporaryRanges",
            table: "AccessPolicies");
    }
}
