using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sockless.Gate.Common.Migrations;

/// <inheritdoc />
public partial class _20261222165244_LastBackup : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<int>(
            name: "BackupDays",
            table: "AlertSettings",
            type: "integer",
            nullable: false,
            defaultValue: 2);

        migrationBuilder.CreateTable(
            name: "LastBackup",
            columns: table => new
            {
                Id = table.Column<int>(type: "integer", nullable: false),
                At = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                Bytes = table.Column<long>(type: "bigint", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_LastBackup", x => x.Id);
            });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "LastBackup");

        migrationBuilder.DropColumn(
            name: "BackupDays",
            table: "AlertSettings");
    }
}
