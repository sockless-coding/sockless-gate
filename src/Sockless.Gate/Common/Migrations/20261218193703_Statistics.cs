using System;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;

#nullable disable

namespace Sockless.Gate.Common.Migrations;

/// <inheritdoc />
public partial class _20261218193703_Statistics : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "BlockedRequests",
            columns: table => new
            {
                Id = table.Column<long>(type: "bigint", nullable: false)
                    .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                At = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                HostId = table.Column<Guid>(type: "uuid", nullable: false),
                Outcome = table.Column<int>(type: "integer", nullable: false),
                ClientIp = table.Column<string>(type: "text", nullable: false),
                Country = table.Column<string>(type: "text", nullable: false),
                Method = table.Column<string>(type: "text", nullable: false),
                Path = table.Column<string>(type: "text", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_BlockedRequests", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "LogPosition",
            columns: table => new
            {
                Id = table.Column<int>(type: "integer", nullable: false),
                File = table.Column<string>(type: "text", nullable: false),
                Offset = table.Column<long>(type: "bigint", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_LogPosition", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "Traffic",
            columns: table => new
            {
                Size = table.Column<int>(type: "integer", nullable: false),
                Start = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                HostId = table.Column<Guid>(type: "uuid", nullable: false),
                Outcome = table.Column<int>(type: "integer", nullable: false),
                Country = table.Column<string>(type: "text", nullable: false),
                Requests = table.Column<long>(type: "bigint", nullable: false),
                Bytes = table.Column<long>(type: "bigint", nullable: false),
                Time1 = table.Column<long>(type: "bigint", nullable: false),
                Time2 = table.Column<long>(type: "bigint", nullable: false),
                Time3 = table.Column<long>(type: "bigint", nullable: false),
                Time4 = table.Column<long>(type: "bigint", nullable: false),
                Time5 = table.Column<long>(type: "bigint", nullable: false),
                Time6 = table.Column<long>(type: "bigint", nullable: false),
                Time7 = table.Column<long>(type: "bigint", nullable: false),
                Time8 = table.Column<long>(type: "bigint", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Traffic", x => new { x.Size, x.Start, x.HostId, x.Outcome, x.Country });
            });

        migrationBuilder.CreateIndex(
            name: "IX_BlockedRequests_At",
            table: "BlockedRequests",
            column: "At");

        migrationBuilder.CreateIndex(
            name: "IX_Traffic_HostId",
            table: "Traffic",
            column: "HostId");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "BlockedRequests");

        migrationBuilder.DropTable(
            name: "LogPosition");

        migrationBuilder.DropTable(
            name: "Traffic");
    }
}
