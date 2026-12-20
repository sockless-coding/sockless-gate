using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sockless.Gate.Common.Migrations;

/// <inheritdoc />
public partial class _20261220133100_OwnCertificate : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<Guid>(
            name: "OwnCertificateId",
            table: "Settings",
            type: "uuid",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "OwnIssuer",
            table: "Settings",
            type: "text",
            nullable: true);

        migrationBuilder.UpdateData(
            table: "Settings",
            keyColumn: "Id",
            keyValue: 1,
            columns: new[] { "OwnCertificateId", "OwnIssuer" },
            values: new object[] { null, null });

        migrationBuilder.CreateIndex(
            name: "IX_Settings_OwnCertificateId",
            table: "Settings",
            column: "OwnCertificateId");

        migrationBuilder.AddForeignKey(
            name: "FK_Settings_Certificates_OwnCertificateId",
            table: "Settings",
            column: "OwnCertificateId",
            principalTable: "Certificates",
            principalColumn: "Id",
            onDelete: ReferentialAction.Restrict);

        // gate.yml named this issuer until now.
        migrationBuilder.Sql("""UPDATE "Settings" SET "OwnIssuer" = 'le' WHERE EXISTS (SELECT 1 FROM "Issuers" WHERE "Name" = 'le')""");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropForeignKey(
            name: "FK_Settings_Certificates_OwnCertificateId",
            table: "Settings");

        migrationBuilder.DropIndex(
            name: "IX_Settings_OwnCertificateId",
            table: "Settings");

        migrationBuilder.DropColumn(
            name: "OwnCertificateId",
            table: "Settings");

        migrationBuilder.DropColumn(
            name: "OwnIssuer",
            table: "Settings");
    }
}
