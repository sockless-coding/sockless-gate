using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sockless.Gate.Common.Migrations;

/// <inheritdoc />
public partial class _20261220184646_SignInServices : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<Guid>(
            name: "SignInServiceId",
            table: "Hosts",
            type: "uuid",
            nullable: true);

        migrationBuilder.AddColumn<bool>(
            name: "SkipSignIn",
            table: "HostRoutes",
            type: "boolean",
            nullable: false,
            defaultValue: false);

        migrationBuilder.CreateTable(
            name: "SignInServices",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uuid", nullable: false),
                Name = table.Column<string>(type: "text", nullable: false),
                Address = table.Column<string>(type: "text", nullable: false),
                ResponseHeaders = table.Column<List<string>>(type: "text[]", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_SignInServices", x => x.Id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_Hosts_SignInServiceId",
            table: "Hosts",
            column: "SignInServiceId");

        migrationBuilder.CreateIndex(
            name: "IX_SignInServices_Name",
            table: "SignInServices",
            column: "Name",
            unique: true);

        migrationBuilder.AddForeignKey(
            name: "FK_Hosts_SignInServices_SignInServiceId",
            table: "Hosts",
            column: "SignInServiceId",
            principalTable: "SignInServices",
            principalColumn: "Id",
            onDelete: ReferentialAction.Restrict);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropForeignKey(
            name: "FK_Hosts_SignInServices_SignInServiceId",
            table: "Hosts");

        migrationBuilder.DropTable(
            name: "SignInServices");

        migrationBuilder.DropIndex(
            name: "IX_Hosts_SignInServiceId",
            table: "Hosts");

        migrationBuilder.DropColumn(
            name: "SignInServiceId",
            table: "Hosts");

        migrationBuilder.DropColumn(
            name: "SkipSignIn",
            table: "HostRoutes");
    }
}
