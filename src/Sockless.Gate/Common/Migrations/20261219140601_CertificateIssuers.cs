using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sockless.Gate.Common.Migrations;

/// <inheritdoc />
public partial class _20261219140601_CertificateIssuers : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<bool>(
            name: "IssuersTakenOver",
            table: "Settings",
            type: "boolean",
            nullable: false,
            defaultValue: false);

        migrationBuilder.CreateTable(
            name: "DnsAccounts",
            columns: table => new
            {
                Provider = table.Column<string>(type: "text", nullable: false),
                ProtectedFields = table.Column<string>(type: "text", nullable: false),
                UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_DnsAccounts", x => x.Provider);
            });

        migrationBuilder.CreateTable(
            name: "Issuers",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uuid", nullable: false),
                Name = table.Column<string>(type: "text", nullable: false),
                Label = table.Column<string>(type: "text", nullable: false),
                Challenge = table.Column<string>(type: "text", nullable: false),
                DnsProvider = table.Column<string>(type: "text", nullable: true),
                Email = table.Column<string>(type: "text", nullable: false),
                CaServer = table.Column<string>(type: "text", nullable: false),
                CaCertificates = table.Column<string>(type: "text", nullable: false),
                Storage = table.Column<string>(type: "text", nullable: false),
                EabKeyId = table.Column<string>(type: "text", nullable: false),
                ProtectedEabKey = table.Column<string>(type: "text", nullable: false),
                InTraefikFile = table.Column<bool>(type: "boolean", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Issuers", x => x.Id);
                table.ForeignKey(
                    name: "FK_Issuers_DnsAccounts_DnsProvider",
                    column: x => x.DnsProvider,
                    principalTable: "DnsAccounts",
                    principalColumn: "Provider",
                    onDelete: ReferentialAction.Restrict);
            });

        migrationBuilder.UpdateData(
            table: "Settings",
            keyColumn: "Id",
            keyValue: 1,
            column: "IssuersTakenOver",
            value: false);

        migrationBuilder.CreateIndex(
            name: "IX_Issuers_DnsProvider",
            table: "Issuers",
            column: "DnsProvider");

        migrationBuilder.CreateIndex(
            name: "IX_Issuers_Name",
            table: "Issuers",
            column: "Name",
            unique: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "Issuers");

        migrationBuilder.DropTable(
            name: "DnsAccounts");

        migrationBuilder.DropColumn(
            name: "IssuersTakenOver",
            table: "Settings");
    }
}
